package module

import (
	"context"
	"errors"
	"fmt"

	"github.com/gardenlinux/glci/internal/concurrency"
	"github.com/gardenlinux/glci/internal/graph"
	"github.com/gardenlinux/glci/internal/log"
)

// Start starts the modules reachable from targets. The returned stop function stops them. A lazy start skips modules marked lazy.
func (r *Root) Start(ctx context.Context, lazy bool, targets ...Configurable) (func(context.Context) error, error) {
	if !r.configured {
		return nil, errors.New("not configured")
	}

	r.startedModulesMtx.Lock()
	defer r.startedModulesMtx.Unlock()

	configurables, err := r.start(ctx, lazy, targets)
	if err != nil {
		return nil, err
	}

	var stopped bool
	return func(ctx context.Context) error {
		r.startedModulesMtx.Lock()
		defer r.startedModulesMtx.Unlock()

		if stopped {
			return nil
		}
		stopped = true

		for i := 0; i < len(configurables); i++ {
			b := configurables[i].base()
			configurables = append(configurables, b.attachedStarts...)
			b.attachedStarts = nil
		}

		finished := make(map[Module]struct{})
		for _, c := range configurables {
			m, ok := c.(Module)
			if !ok {
				continue
			}

			r.startedModules[m]--
			if r.startedModules[m] == 0 {
				delete(r.startedModules, m)
				finished[m] = struct{}{}
			}
		}

		return r.stop(ctx, configurables, finished)
	}, nil
}

// StartAttached starts targets and ties their lifetime to b, stopping them when b is stopped. A lazy start skips modules marked lazy.
func (b *Base) StartAttached(ctx context.Context, lazy bool, targets ...Configurable) error {
	if !b.root.configured {
		return errors.New("not configured")
	}

	b.root.startedModulesMtx.Lock()
	defer b.root.startedModulesMtx.Unlock()

	configurables, err := b.root.start(ctx, lazy, targets)
	if err != nil {
		return err
	}

	b.attachedStarts = append(b.attachedStarts, configurables...)

	return nil
}

func (r *Root) start(ctx context.Context, lazy bool, targets []Configurable) ([]Configurable, error) {
	configurables, err := r.selectConfigurables(lazy, targets)
	if err != nil {
		return nil, err
	}

	var startedModules []Module
	err = concurrency.RunTasksSync(ctx, configurables, r.localDeps(configurables, false),
		func(ctx context.Context, c Configurable) (concurrency.ResultSyncFunc, error) {
			m, ok := c.(Module)
			if !ok {
				return nil, nil
			}

			if r.startedModules[m] != 0 {
				return nil, nil
			}

			log.Debug(ctx, "Starting module", "module", fmt.Sprintf("%T", m))
			inErr := m.Start(ctx)
			if inErr != nil {
				return nil, fmt.Errorf("cannot start %T: %w", m, inErr)
			}

			return func() error {
				startedModules = append(startedModules, m)

				return nil
			}, nil
		}, concurrency.FailureModeSkipDependents)
	if err != nil {
		started := make(map[Module]struct{}, len(startedModules))
		for _, m := range startedModules {
			started[m] = struct{}{}
		}

		stopErr := r.stop(context.WithoutCancel(ctx), configurables, started)
		return nil, errors.Join(err, stopErr)
	}

	for _, c := range configurables {
		m, ok := c.(Module)
		if ok {
			r.startedModules[m]++
		}
	}

	return configurables, nil
}

func (r *Root) selectConfigurables(lazy bool, targets []Configurable) ([]Configurable, error) {
	candidates, err := graph.ReachableSet(targets, func(c Configurable) ([]Configurable, error) {
		return r.deps[c], nil
	})
	if err != nil {
		return nil, err
	}

	configurables := make([]Configurable, 0, len(candidates))
	for _, c := range candidates {
		if lazy && c.base().lazy {
			continue
		}

		configurables = append(configurables, c)
	}

	return configurables, nil
}

func (r *Root) stop(ctx context.Context, configurables []Configurable, targets map[Module]struct{}) error {
	return concurrency.RunTasks(ctx, configurables, r.localDeps(configurables, true), func(ctx context.Context, c Configurable) error {
		m, ok := c.(Module)
		if !ok {
			return nil
		}

		_, ok = targets[m]
		if !ok {
			return nil
		}

		log.Debug(ctx, "Stopping module", "module", fmt.Sprintf("%T", m))
		inErr := m.Stop(ctx)
		if inErr != nil {
			return fmt.Errorf("cannot stop %T: %w", m, inErr)
		}

		return nil
	}, concurrency.FailureModeContinue)
}

func (r *Root) localDeps(configurables []Configurable, reverse bool) func(Configurable) ([]Configurable, error) {
	local := make(map[Configurable]struct{}, len(configurables))
	for _, c := range configurables {
		local[c] = struct{}{}
	}

	neighbors := make(map[Configurable][]Configurable, len(configurables))
	for _, c := range configurables {
		for _, d := range r.deps[c] {
			_, ok := local[d]
			if !ok {
				continue
			}

			if reverse {
				neighbors[d] = append(neighbors[d], c)
			} else {
				neighbors[c] = append(neighbors[c], d)
			}
		}
	}

	return func(c Configurable) ([]Configurable, error) {
		return neighbors[c], nil
	}
}
