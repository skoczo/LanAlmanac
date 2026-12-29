package oci

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	semverRe = regexp.MustCompile(`^(v?)(\d+)\.(\d+)(?:\.(\d+))?(.*)$`)
	prereleaseMarkers = []string{
		"-alpha", ".alpha", "-beta", ".beta", "-rc", ".rc",
		"-dev", "-nightly", "-snapshot", "-preview", "-pre", "-canary",
	}
)

type ParsedSemver struct {
	Raw          string
	Prefix       string
	Major        int
	Minor        int
	Patch        int
	HasPatch     bool
	FlavorSuffix string
	IsPrerelease bool
}

// ParseSemver parses pinned tags such as "v3.1.2", "1.25.4-alpine", or "2.4-slim".
// Floating tags like "latest" or "16-alpine" return ok=false.
func ParseSemver(tag string) (ParsedSemver, bool) {
	t := strings.TrimSpace(tag)
	m := semverRe.FindStringSubmatch(t)
	if m == nil {
		return ParsedSemver{}, false
	}
	major, err1 := strconv.Atoi(m[2])
	minor, err2 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil {
		return ParsedSemver{}, false
	}
	patch := 0
	hasPatch := false
	if m[4] != "" {
		p, err := strconv.Atoi(m[4])
		if err != nil {
			return ParsedSemver{}, false
		}
		patch = p
		hasPatch = true
	}
	rest := m[5]
	lowerRest := strings.ToLower(rest)
	isPre := false
	for _, marker := range prereleaseMarkers {
		if strings.Contains(lowerRest, marker) {
			isPre = true
			break
		}
	}
	return ParsedSemver{
		Raw:          t,
		Prefix:       m[1],
		Major:        major,
		Minor:        minor,
		Patch:        patch,
		HasPatch:     hasPatch,
		FlavorSuffix: rest,
		IsPrerelease: isPre,
	}, true
}

// Compare compares two ParsedSemver values (returns -1, 0, or +1).
func (a ParsedSemver) Compare(b ParsedSemver) int {
	if a.Major != b.Major {
		if a.Major < b.Major {
			return -1
		}
		return 1
	}
	if a.Minor != b.Minor {
		if a.Minor < b.Minor {
			return -1
		}
		return 1
	}
	if a.Patch != b.Patch {
		if a.Patch < b.Patch {
			return -1
		}
		return 1
	}
	return 0
}

// UpdateType classifies the upgrade from current to candidate.
func ClassifyUpdate(current, candidate ParsedSemver) string {
	if candidate.Major > current.Major {
		return "MAJOR"
	}
	if candidate.Minor > current.Minor {
		return "MINOR"
	}
	return "PATCH"
}

// SelectBestSemverUpdate picks the highest newer tag matching flavor suffix, prerelease rule, and pin policy.
func SelectBestSemverUpdate(
	currentTag string,
	availableTags []string,
	pinPolicy string,
	includePrereleases bool,
) (bestTag string, updateType string, ok bool) {
	if strings.EqualFold(pinPolicy, "IGNORED") {
		return "", "", false
	}
	cur, isSemver := ParseSemver(currentTag)
	if !isSemver {
		return "", "", false
	}

	var best ParsedSemver
	found := false

	for _, raw := range availableTags {
		cand, parsed := ParseSemver(raw)
		if !parsed {
			continue
		}
		if cand.HasPatch != cur.HasPatch {
			continue
		}
		if !strings.EqualFold(cand.FlavorSuffix, cur.FlavorSuffix) {
			continue
		}
		if cand.IsPrerelease && !includePrereleases {
			continue
		}
		if cand.Compare(cur) <= 0 {
			continue
		}
		uType := ClassifyUpdate(cur, cand)
		if !allowedByPolicy(uType, pinPolicy) {
			continue
		}
		if !found || cand.Compare(best) > 0 {
			best = cand
			found = true
		}
	}

	if !found {
		return "", "", false
	}
	return best.Raw, ClassifyUpdate(cur, best), true
}

func allowedByPolicy(updateType, pinPolicy string) bool {
	switch strings.ToUpper(strings.TrimSpace(pinPolicy)) {
	case "IGNORED":
		return false
	case "PATCH_ONLY":
		return updateType == "PATCH"
	case "MINOR_AND_PATCH":
		return updateType == "PATCH" || updateType == "MINOR"
	default: // ALL_STABLE
		return true
	}
}
