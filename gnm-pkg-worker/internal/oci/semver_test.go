package oci

import "testing"

func TestSelectBestSemverUpdate_PreservesFlavorAndSkipsPrereleases(t *testing.T) {
	tags := []string{
		"1.25.0-alpine",
		"1.25.3-alpine",
		"1.26.0-alpine",
		"1.26.1-rc1-alpine",
		"1.27.0-bookworm",
		"2.0.0-alpine",
		"latest",
	}

	best, uType, ok := SelectBestSemverUpdate("1.25.0-alpine", tags, "ALL_STABLE", false)
	if !ok {
		t.Fatalf("expected update to be found")
	}
	if best != "2.0.0-alpine" || uType != "MAJOR" {
		t.Fatalf("expected 2.0.0-alpine (MAJOR), got %s (%s)", best, uType)
	}

	best, uType, ok = SelectBestSemverUpdate("1.25.0-alpine", tags, "MINOR_AND_PATCH", false)
	if !ok || best != "1.26.0-alpine" || uType != "MINOR" {
		t.Fatalf("expected 1.26.0-alpine (MINOR), got %s (%s) ok=%v", best, uType, ok)
	}

	best, uType, ok = SelectBestSemverUpdate("1.25.0-alpine", tags, "PATCH_ONLY", false)
	if !ok || best != "1.25.3-alpine" || uType != "PATCH" {
		t.Fatalf("expected 1.25.3-alpine (PATCH), got %s (%s) ok=%v", best, uType, ok)
	}

	_, _, ok = SelectBestSemverUpdate("1.25.0-alpine", tags, "IGNORED", false)
	if ok {
		t.Fatalf("expected IGNORED policy to return no update")
	}
}

func TestParseSemver_FloatingTagsReturnFalse(t *testing.T) {
	for _, tag := range []string{"latest", "stable", "16", "16-alpine", "edge"} {
		if _, ok := ParseSemver(tag); ok {
			t.Fatalf("expected floating tag %q not to parse as semver", tag)
		}
	}
}
