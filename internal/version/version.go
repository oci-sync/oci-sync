// SPDX-License-Identifier: Apache-2.0

// Package version is the version of OCI Sync that runs. Releases set it with
// -ldflags "-X ocisync/internal/version.Version=X.Y.Z".
package version

// Version is "dev" in a build that did not set it.
var Version = "dev"
