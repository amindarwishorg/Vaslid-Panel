// Package version exposes build metadata injected through -ldflags.
package version

// These values are overridden at build time, e.g.
//
//	go build -ldflags "-X github.com/amindarwishorg/vaslid-panel/internal/version.Version=v0.1.0"
var (
	Version = "v0.0.0-dev"
	Commit  = "unknown"
	// Repo is the GitHub "owner/name" that release assets are fetched from.
	Repo = "amindarwishorg/Vaslid-Panel"
	// NodeInstallerSHA256 is the sha256 of the install-node.sh shipped in the
	// same release. It is embedded so the panel can print a checksum-pinned
	// node install command. Empty in dev builds.
	NodeInstallerSHA256 = ""
	// NodeUpdaterSHA256 is the sha256 of update-node.sh of the same release.
	NodeUpdaterSHA256 = ""
)

// ContractVersion is the panel<->agent API contract version. The panel refuses
// to drive agents whose major contract version differs.
const ContractVersion = 1

// ReleaseAssetURL returns the download URL of a release asset for this build.
func ReleaseAssetURL(asset string) string {
	return "https://github.com/" + Repo + "/releases/download/" + Version + "/" + asset
}
