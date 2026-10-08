package windowsinstall

import (
	"context"
	"path/filepath"
)

func (n *nativeInstall) removeFileAction(path string) Action {
	return Action{Name: "remove-file:" + filepath.Base(path), Apply: func(ctx context.Context) (Undo, error) {
		previous, err := n.readManaged(path, false)
		if err != nil {
			return func(context.Context) error { return nil }, err
		}
		n.backups = append(n.backups, previous)
		undo := func(context.Context) error {
			return n.publish(inputFile{path: path, body: previous})
		}
		return undo, removeManagedFile(ctx, path)
	}}
}
