// The PUT /tar differential's reader: how Go's archive/tar, the reader podman's
// copier uses, walks each plain tar archive named on the command line. One JSON line per
// archive: every member Next returns (name and link name in hex, typeflag, size, mode, the
// sha256 of its data as an extractor reads it, and the owner podman's copier would map: uid, gid,
// user and group names, and which owner records its PAX header held) and how the walk ended:
// "END" (io.EOF), or the error Next or the data read returned.
package main

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
)

type member struct {
	Name     string   `json:"name_hex"`
	Linkname string   `json:"linkname_hex"`
	Typeflag int      `json:"typeflag"`
	Size     int64    `json:"size"`
	Mode     int64    `json:"mode"`
	Sha256   string   `json:"sha256"`
	Uid      int      `json:"uid"`
	Gid      int      `json:"gid"`
	Uname    string   `json:"uname"`
	Gname    string   `json:"gname"`
	OwnerPax []string `json:"pax_owner_keys"`
}

type walk struct {
	Path    string   `json:"path"`
	Members []member `json:"members"`
	End     string   `json:"end"`
}

func read(path string) walk {
	result := walk{Path: path, Members: []member{}}
	file, err := os.Open(path)
	if err != nil {
		result.End = "OPEN " + err.Error()
		return result
	}
	defer file.Close()
	reader := tar.NewReader(file)
	for {
		header, err := reader.Next()
		if err == io.EOF {
			result.End = "END"
			return result
		}
		if err != nil {
			result.End = "ERROR " + err.Error()
			return result
		}
		owners := []string{}
		for _, key := range []string{"uid", "gid", "uname", "gname"} {
			if _, ok := header.PAXRecords[key]; ok {
				owners = append(owners, key)
			}
		}
		digest := sha256.New()
		_, err = io.Copy(digest, reader)
		result.Members = append(result.Members, member{
			Name:     hex.EncodeToString([]byte(header.Name)),
			Linkname: hex.EncodeToString([]byte(header.Linkname)),
			Typeflag: int(header.Typeflag),
			Size:     header.Size,
			Mode:     header.Mode,
			Sha256:   hex.EncodeToString(digest.Sum(nil)),
			Uid:      header.Uid,
			Gid:      header.Gid,
			Uname:    header.Uname,
			Gname:    header.Gname,
			OwnerPax: owners,
		})
		if err != nil {
			result.End = "DATA " + err.Error()
			return result
		}
	}
}

func main() {
	encoder := json.NewEncoder(os.Stdout)
	for _, path := range os.Args[1:] {
		if err := encoder.Encode(read(path)); err != nil {
			os.Exit(1)
		}
	}
}
