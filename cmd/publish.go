package main

import (
	"context"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/gardenlinux/glci/internal/cli"
	"github.com/gardenlinux/glci/internal/glci"
	"github.com/gardenlinux/glci/internal/log"
)

func publishCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "publish",
		Short: "Publish a Garden Linux release to cloud providers",
		Args:  cobra.NoArgs,
		RunE:  cli.RunFunc(publish),
	}

	c.Flags().StringP("version", "v", "", "release version")
	c.Flags().StringP("commit", "c", "", "release commit(ish)")
	c.Flags().Bool("replicate", false, "replicate artifacts between object sources before publishing")
	c.Flags().Bool("unreplicate", false, "unreplicate artifacts from object sources after publishing")
	c.Flags().Bool("omit-irreversible", false, "omit publishing anything that cannot be unpublished (implies --omit-component-descriptor)")
	c.Flags().Bool("omit-component-descriptor", false, "omit publishing a component descriptor")

	return c
}

func publish(ctx context.Context, cfg *viper.Viper, _ []string) error {
	log.Info(ctx, "GLCI", "version", version)

	g, err := glci.New(cfg.AllSettings())
	if err != nil {
		return err
	}

	var stop func(context.Context) error
	stop, err = g.Start(ctx, false, g.Publisher)
	if err != nil {
		return fmt.Errorf("cannot start publisher: %w", err)
	}
	defer func() {
		_ = stop(context.WithoutCancel(ctx))
	}()

	if cfg.GetBool("replicate") {
		err = g.Publisher.Replicate(ctx, cfg.GetString("version"), cfg.GetString("commit"))
		if err != nil {
			return err
		}
	}

	err = g.Publisher.Publish(ctx, cfg.GetString("version"), cfg.GetString("commit"), cfg.GetBool("omit-irreversible"),
		cfg.GetBool("omit-component-descriptor"))
	if err != nil {
		return err
	}

	if cfg.GetBool("unreplicate") {
		err = g.Publisher.Unreplicate(ctx, cfg.GetString("version"), cfg.GetString("commit"), false)
		if err != nil {
			return err
		}
	}

	return stop(context.WithoutCancel(ctx))
}
