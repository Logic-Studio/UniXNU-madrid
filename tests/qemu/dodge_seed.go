// SPDX-License-Identifier: BSD-2-Clause-Patent
// Build an empty development Data container. No restore image is an input.
// The only regular file is a disposable marker for the block persistence test.
package main

import (
	"fmt"
	"os"
	"path"
	"time"

	"github.com/deploymenttheory/go-apfs-v2/pkg/apfswrite"
	"github.com/deploymenttheory/go-apfs-v2/pkg/hostdata"
	"github.com/deploymenttheory/go-apfs-v2/pkg/osversion"
	"github.com/google/uuid"
)

const size = 512 << 20

func build(file *os.File) error {
	stamp := time.Unix(1735689600, 0).UTC()
	times := &hostdata.FileTimes{Birth: stamp, Modify: stamp, Change: stamp, Access: stamp}
	dirs := make(map[string]*apfswrite.Entry)
	add := func(name string, mode os.FileMode, id uint32) *apfswrite.Entry {
		var flags uint32
		node := &apfswrite.Entry{Name: path.Base(name), Mode: mode, ModeExplicit: true,
			UID: id, GID: id, BSDFlags: &flags, Times: times, Xattrs: map[string][]byte{}}
		if name != "." {
			parent := dirs[path.Dir(name)]
			parent.Children = append(parent.Children, node)
		}
		dirs[name] = node
		return node
	}
	for _, name := range []string{".", "db", "run", "log", "preferences", "containers",
		"containers/Bundle", "containers/Data", "containers/Data/System", "containers/Shared",
		"containers/Shared/SystemGroup", "containers/Temp", "root", "root/Library", "root/Library/Preferences"} {
		add(name, os.ModeDir|0755, 0)
	}
	for _, name := range []string{"mobile", "mobile/Library", "mobile/Library/Preferences", "mobile/tmp"} {
		add(name, os.ModeDir|0755, 501)
	}
	add("tmp", os.ModeDir|os.ModeSticky|0777, 0)
	add("keybags", os.ModeDir|0700, 0)
	marker := add("db/madrid-qemu-test.bin", 0600, 0)
	marker.Data = make([]byte, 4096)
	copy(marker.Data, "MADRID-DODGE-DATA-24A446-SEED\n")
	if err := file.Truncate(size); err != nil {
		return err
	}
	return apfswrite.CreateContainer(file, size, &apfswrite.CreateOptions{
		TargetVersion: osversion.Version{Major: 15}, BlockSize: 4096, VolumeName: "Data",
		CaseSensitive: true, FixedTime: stamp, Role: 0, Root: dirs["."],
		ContainerUUID: uuid.MustParse("e641ff0a-ca00-5384-ae38-c513d7446fcb"),
		VolumeUUID: uuid.MustParse("10288899-7ae3-5afb-9fca-e3935e0d413c"),
	})
}

func main() {
	if len(os.Args) != 2 {
		panic("provide one new regular file name")
	}
	out, err := os.OpenFile(os.Args[1], os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		panic(err)
	}
	err = build(out)
	closed := out.Close()
	if err != nil {
		panic(err)
	}
	if closed != nil {
		panic(closed)
	}
	fmt.Println("Created Madrid 24A446 development Data container")
}
