package utils

import (
	"log/slog"
	"os"
)

func InitLogger(env string) {
	level := slog.LevelInfo
	if env != "production" {
		level = slog.LevelDebug
	}

	opts := &slog.HandlerOptions{
		Level: level,
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, opts))
	slog.SetDefault(logger)
}
