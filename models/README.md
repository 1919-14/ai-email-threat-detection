# Models and geodata

Only the GeoLite2 geodata files are tracked here (via Git LFS). Large model
weights such as `laya-email-finetuned/` stay local and are gitignored.

## GeoLite2-City database

`GeoLite2-City.mmdb` is the unmodified MaxMind **GeoLite2-City** database from
the archive `GeoLite2-City_20261222.tar.gz`:

- Archive SHA-256: `13f099d638303925914c9c3c8b2ed9b7edddd1f9491a7e69d58222a2996eaf10`
- MMDB SHA-256: `818a6606dbe8aadecf5fbd460e5989bd626e33ae06de1e387fe5ccc76b04dcaa`
- MMDB size: 50,345,157 bytes
- Release date: 2026-12-22

Attribution (required by MaxMind):
**This product includes GeoLite Data created by MaxMind, available from
[https://www.maxmind.com](https://www.maxmind.com).**

Use is governed by the GeoLite End User License Agreement
(<https://www.maxmind.com/en/geolite/eula>) and the Creative Commons
Attribution-ShareAlike 4.0 International License. The original
`LICENSE.txt`, `COPYRIGHT.txt` and `README.txt` from the archive are kept
verbatim in [`geolite2/`](geolite2/).

### How it is loaded

- Docker Compose bind-mounts `./models` read-only at `/models`, and the default
  `GEOIP_DB_PATH` is `/models/GeoLite2-City.mmdb`.
- For local (non-container) runs, point `GEOIP_DB_PATH` at this file.
- If the file is missing (for example a clone without Git LFS objects), the
  locator degrades to "unavailable" and reports still complete.

### Git LFS

```bash
git lfs install
git lfs pull
```

CI does not fetch LFS objects by default (tests use fake readers and do not
need the 50 MB database), so the LFS bandwidth quota is not consumed on every
build.

### Updating the database

Download a fresh GeoLite2-City archive from MaxMind (free account required),
then replace `GeoLite2-City.mmdb` and the three files under `geolite2/`, and
update the checksums and release date above. Keep only the current release
(do not commit old database versions). GeoLite2 releases are periodic; update
at least monthly and remove outdated copies.
