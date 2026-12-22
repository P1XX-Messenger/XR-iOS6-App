# Local host tools

This directory is a drop point for local host executables and is not populated
by the repository.

If `ipsw`, `img4`, or `tsschecker` is present here, the CLI detects it
automatically:

```
bin/ipsw
bin/img4
bin/tsschecker
```

Other required tools (for example `irecovery`, `usbliter8ctl`, `hdiutil`,
`codesign`, `idevice_id`, `ideviceinfo`) are found in `PATH`, Homebrew, or
the standard usbliter8 remote app location.

Executables placed here are ignored by Git. No Apple firmware, signing
tickets, or device-bound binaries belong in this directory.
