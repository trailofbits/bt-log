// bt-log-read-batch reconstructs a published batch using only public GETs.
// Output is consumed by the proof DB writer after an interrupted append.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/trailofbits/bt-log/internal/pypi"
	tlog "github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/tessera/api/layout"
	"github.com/transparency-dev/tessera/client"
	"golang.org/x/mod/sumdb/note"
)

func main() {
	base := flag.String("log-url", "", "public log URL")
	key := flag.String("public-key", "", "log note verifier file")
	first := flag.Uint64("first", 0, "first pending index")
	count := flag.Uint64("count", 0, "number of pending entries")
	flag.Parse()
	if err := run(*base, *key, *first, *count); err != nil {
		log.Fatal(err)
	}
}

func run(base, key string, first, count uint64) error {
	u, err := url.Parse(strings.TrimRight(base, "/") + "/")
	if err != nil {
		return err
	}
	f, err := client.NewHTTPFetcher(u, &http.Client{Timeout: 30 * time.Second})
	if err != nil {
		return err
	}
	k, err := os.ReadFile(key)
	if err != nil {
		return err
	}
	v, err := note.NewVerifier(strings.TrimSpace(string(k)))
	if err != nil {
		return err
	}
	ctx := context.Background()
	raw, err := f.ReadCheckpoint(ctx)
	if err != nil {
		return err
	}
	cp, _, _, err := tlog.ParseCheckpoint(raw, v.Name(), v)
	if err != nil {
		return err
	}
	if first > cp.Size || cp.Size-first != count || count == 0 {
		return fmt.Errorf("pending range [%d,+%d) does not match published size %d; not replaying", first, count, cp.Size)
	}
	pb, err := client.NewProofBuilder(ctx, cp.Size, f.ReadTile)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	if err = enc.Encode(raw); err != nil {
		return err
	}
	for r := range layout.Range(first, count, cp.Size) {
		b, err := client.GetEntryBundle(ctx, f.ReadEntryBundle, r.Index, cp.Size)
		if err != nil {
			return err
		}
		if uint(len(b.Entries)) < r.First+r.N {
			return fmt.Errorf("short entry bundle %d", r.Index)
		}
		for i := r.First; i < r.First+r.N; i++ {
			var entry pypi.Entry
			if err := entry.Unmarshal(b.Entries[i]); err != nil {
				return err
			}
			idx := r.Index*layout.EntryBundleWidth + uint64(i)
			path, err := pb.InclusionProof(ctx, idx)
			if err != nil {
				return err
			}
			if err = enc.Encode(struct {
				Filename string
				Index    uint64
				Path     [][]byte
			}{entry.Filename, idx, path}); err != nil {
				return err
			}
		}
	}
	return nil
}
