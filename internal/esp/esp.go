package esp

import (
	"encoding/binary"
	"fmt"
	"os"
	"path"
	"sort"

	"github.com/diskfs/go-diskfs/backend/file"
	"github.com/diskfs/go-diskfs/filesystem/fat32"
	"github.com/diskfs/go-diskfs/partition/gpt"
)

// Write puts files, keyed by their absolute path, into the FAT32 EFI system
// partition of the raw GPT disk image at image
func Write(image string, files map[string][]byte) error {
	f, err := os.OpenFile(image, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	b := file.New(f, false)
	table, err := gpt.Read(b, 512, 512)
	if err != nil {
		return fmt.Errorf("%s: %w", image, err)
	}
	for _, p := range table.Partitions {
		if p.Type != gpt.EFISystemPartition {
			continue
		}
		sector := int64(table.LogicalSectorSize)
		fs, err := fat32.Read(b, int64(p.End-p.Start+1)*sector, int64(p.Start)*sector, sector)
		if err != nil {
			return fmt.Errorf("%s: EFI system partition: %w", image, err)
		}
		names := make([]string, 0, len(files))
		for name := range files {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if err := fs.Mkdir(path.Dir(name)); err != nil {
				return fmt.Errorf("%s: %w", path.Dir(name), err)
			}
			fl, err := fs.OpenFile(name, os.O_CREATE|os.O_RDWR|os.O_TRUNC)
			if err != nil {
				return err
			}
			if _, err := fl.Write(files[name]); err != nil {
				fl.Close()
				return fmt.Errorf("%s: %w", name, err)
			}
			if err := fl.Close(); err != nil {
				return err
			}
		}
		if err := unknownFree(f, int64(p.Start)*sector); err != nil {
			return err
		}
		return f.Sync()
	}
	return fmt.Errorf("%s: no EFI system partition", image)
}

// unknownFree marks the FSInfo free cluster count and next free cluster as
// unknown, go-diskfs leaves them as they were before the writes
func unknownFree(f *os.File, start int64) error {
	bpb := make([]byte, 512)
	if _, err := f.ReadAt(bpb, start); err != nil {
		return err
	}
	sector := int64(binary.LittleEndian.Uint16(bpb[11:13]))
	fsinfo := int64(binary.LittleEndian.Uint16(bpb[48:50]))
	if fsinfo == 0 || fsinfo == 0xffff {
		return nil
	}
	_, err := f.WriteAt([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, start+fsinfo*sector+488)
	return err
}
