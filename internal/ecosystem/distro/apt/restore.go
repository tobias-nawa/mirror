// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apt

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// errRetry is the answer while a stored folder is held back after an upstream error.
var errRetry = ecosystem.Errorf(ecosystem.CodeUpstreamUnavailable,
	"the upstream failed a moment ago; retry in a minute")

// restored looks path up in the indexes of the index log whose folders inMemory did not check, as after a restart:
// each is found in its Release file again, as a client request would, and read, within the fetches and reads rq may
// still make, the ones of the component and architecture of the file first. A folder is checked again only after
// absentTTL when its Release file was read, and after retryAfterError when the upstream failed. A request that
// finds the restore of a folder running waits for it.
func (a *Adapter) restored(ctx context.Context, f distro.DecodingFetcher, rq *reqState, path string) (hit, error) {
	if a.log == nil {
		return hit{}, nil
	}
	paths, err := a.storedPaths(ctx, rq.sc)
	if err != nil {
		return hit{}, err
	}
	slices.SortStableFunc(paths, func(x, y IndexPath) int { return relevance(y.Dir, path) - relevance(x.Dir, path) })
	var firstErr error
	for _, p := range paths {
		if rq.checked[p.Dir] || distro.CheckPath(p.Path) != nil {
			continue
		}
		h, err := a.restoreOne(ctx, f, rq, p, path)
		if h.ok {
			return h, nil
		}
		firstErr = cmp.Or(firstErr, err)
	}
	return hit{}, firstErr
}

// restoreOne looks path up in the stored folder p: in the folder when the adapter holds it, as after the restore
// of another request, else after its restore, or after the running restore of another request.
func (a *Adapter) restoreOne(ctx context.Context, f distro.DecodingFetcher, rq *reqState, p IndexPath,
	path string) (hit, error) {
	rq.checked[p.Dir] = true
	if h, held, err := a.heldFolder(ctx, f, rq, p.Dir, path); held {
		return h, err
	}
	run, done, err := a.state.beginRestore(rq.sc.key(), p.Dir, a.now())
	switch {
	case run:
		return a.restoreFolder(ctx, f, rq, p, path)
	case done == nil:
		return hit{}, err
	}
	select {
	case <-done:
	case <-ctx.Done():
		return hit{}, context.Cause(ctx)
	}
	h, _, err := a.heldFolder(ctx, f, rq, p.Dir, path)
	return h, err
}

// restoreFolder finds the stored path p in its Release file, reads the index, adds it to the folders, and looks
// path up in it. It ends the restore of the folder: a read Release file holds the folder back for absentTTL, an
// upstream error for retryAfterError, and a request out of fetches, reads, or its share of reads not at all.
func (a *Adapter) restoreFolder(ctx context.Context, f distro.DecodingFetcher, rq *reqState, p IndexPath,
	path string) (hit, error) {
	key := rq.sc.key()
	l, ok, err := a.findListing(ctx, f, rq, p.Path)
	dir, ref, isPackages := packagesRef(l)
	var h hit
	if err == nil && ok && isPackages && dir == p.Dir {
		if h, err = a.readFolder(ctx, f, rq, dir, ref, path); err == nil {
			a.state.add(key, dir, ref)
		}
	}
	switch {
	case errors.Is(err, errBudget) || errors.Is(err, errReadRate):
		a.state.endRestore(key, p.Dir, tried{})
	case err != nil:
		a.state.endRestore(key, p.Dir, tried{until: a.now().Add(retryAfterError), failed: true})
	default:
		a.state.endRestore(key, p.Dir, tried{until: a.now().Add(absentTTL)})
	}
	return h, err
}

// heldFolder looks path up in the folder dir when the adapter holds it. It reports whether it does.
func (a *Adapter) heldFolder(ctx context.Context, f distro.DecodingFetcher, rq *reqState, dir,
	path string) (hit, bool, error) {
	ref, ok := a.state.newest(rq.sc.key(), dir)
	if !ok {
		return hit{}, false, nil
	}
	h, err := a.readFolder(ctx, f, rq, dir, ref, path)
	return h, true, err
}

// storedPaths returns the paths of the index log for sc: the copy in memory, read again after a change.
func (a *Adapter) storedPaths(ctx context.Context, sc scope) ([]IndexPath, error) {
	if paths, ok := a.state.storedPaths(sc.key()); ok {
		return slices.Clone(paths), nil
	}
	paths, err := a.log.Paths(ctx, sc.mirror, sc.upstream, a.maxPaths())
	if err != nil {
		return nil, fmt.Errorf("apt: read the index log: %w", err)
	}
	a.state.setStored(sc.key(), paths)
	return slices.Clone(paths), nil
}

// discovered looks path up in the Packages indexes that the Release files the adapter read for the scope list for
// the component and architecture of the file, in folders it does not hold, within the fetches and reads rq may
// still make. It finds the package of a client whose index folder was pushed out of memory and the index log. A
// folder is added only when its index names the package, so a request for a made-up name pushes no folder out.
func (a *Adapter) discovered(ctx context.Context, f distro.DecodingFetcher, rq *reqState, path string) (hit, error) {
	comp, arch := componentOf(path)
	if comp == "" {
		return hit{}, nil
	}
	var firstErr error
	for _, relDir := range a.state.releases(rq.sc.key()) {
		rel, found, err := a.releaseIn(ctx, f, rq, relDir)
		if err != nil || !found {
			firstErr = cmp.Or(firstErr, err)
			continue
		}
		for _, sub := range folderNames(rel, comp, arch, path) {
			e := rel.entries[sub+"Packages"]
			if a.state.has(rq.sc.key(), relDir+sub) {
				continue
			}
			dir, ref, _ := packagesRef(listing{dir: relDir, path: sub + "Packages", entry: e, rel: rel})
			h, err := a.readFolder(ctx, f, rq, dir, ref, path)
			if h.ok {
				a.state.add(rq.sc.key(), dir, ref)
				return h, nil
			}
			firstErr = cmp.Or(firstErr, err)
		}
	}
	return hit{}, firstErr
}

// componentOf returns the component and the architecture of a package path of a pool, such as main and amd64 for
// pool/main/a/apt/apt_3.0_amd64.deb (the layout of the Debian archive); empty strings for another path.
func componentOf(path string) (string, string) {
	segs := strings.Split(path, "/")
	if len(segs) < 3 || segs[0] != "pool" {
		return "", ""
	}
	name := segs[len(segs)-1]
	name = strings.TrimSuffix(strings.TrimSuffix(name, ".deb"), ".udeb")
	i := strings.LastIndexByte(name, '_')
	if i < 0 || i == len(name)-1 {
		return "", ""
	}
	return segs[1], name[i+1:]
}

// folderNames returns the index folders below the suite of rel that may list a package of comp and arch, and that
// rel lists a Packages index for: binary-<arch>; for a package of the architecture all binary-all, then the
// folders of every architecture of the component, which list such packages too. An installer package (.udeb) is
// in debian-installer/.
func folderNames(rel release, comp, arch, path string) []string {
	base := comp + "/"
	if strings.HasSuffix(path, ".udeb") {
		base += "debian-installer/"
	}
	var out []string
	if _, ok := rel.entries[base+"binary-"+arch+"/Packages"]; ok {
		out = append(out, base+"binary-"+arch+"/")
	}
	if arch != "all" {
		return out
	}
	var others []string
	for p := range rel.entries {
		sub, ok := strings.CutSuffix(p, "Packages")
		rest, isBinary := strings.CutPrefix(sub, base+"binary-")
		if ok && isBinary && rest != "all/" && strings.Count(rest, "/") == 1 {
			others = append(others, sub)
		}
	}
	slices.Sort(others)
	return append(out, others...)
}

// relevance ranks an index folder for a package path: 2 when the folder is the one of the component and
// architecture of the package, 1 for the folder of its component, 0 otherwise.
func relevance(dir, path string) int {
	comp, arch := componentOf(path)
	if comp == "" || !strings.Contains("/"+dir, "/"+comp+"/") {
		return 0
	}
	if strings.HasSuffix(dir, "/binary-"+arch+"/") || arch == "all" && strings.Contains(dir, "/binary-") {
		return 2
	}
	return 1
}
