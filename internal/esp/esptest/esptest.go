package esptest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/diskfs/go-diskfs/backend/file"
	"github.com/diskfs/go-diskfs/filesystem/fat32"
	"github.com/diskfs/go-diskfs/partition/gpt"
)

const (
	start = 2048
	end   = start + 80*2048 - 1
)

// Image makes a GPT disk image in dir whose one partition is of type typ,
// FAT32 with /provision/pinnedpubkey if it is an EFI system partition
func Image(t *testing.T, dir string, typ gpt.Type) string {
	t.Helper()
	p := filepath.Join(dir, "disk.raw")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	size := int64(end+2048) * 512
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	table := &gpt.Table{
		LogicalSectorSize:  512,
		PhysicalSectorSize: 512,
		ProtectiveMBR:      true,
		Partitions:         []*gpt.Partition{{Index: 1, Start: start, End: end, Type: typ, Name: "ESP"}},
	}
	b := file.New(f, false)
	w, err := b.Writable()
	if err != nil {
		t.Fatal(err)
	}
	if err := table.Write(w, size); err != nil {
		t.Fatal(err)
	}
	if typ != gpt.EFISystemPartition {
		return p
	}
	fs, err := fat32.Create(b, (end-start+1)*512, start*512, 512, "ESP", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := fs.Mkdir("/provision"); err != nil {
		t.Fatal(err)
	}
	fl, err := fs.OpenFile("/provision/pinnedpubkey", os.O_CREATE|os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fl.Write([]byte("sha256//pin\n")); err != nil {
		t.Fatal(err)
	}
	fl.Close()
	return p
}

// Read reads name from the ESP of an image made by Image
func Read(t *testing.T, image, name string) string {
	t.Helper()
	f, err := os.Open(image)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fs, err := fat32.Read(file.New(f, true), (end-start+1)*512, start*512, 512)
	if err != nil {
		t.Fatal(err)
	}
	data, err := fs.ReadFile(name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return string(data)
}
