# Compared with Dependency-Track

[OWASP Dependency-Track](https://dependencytrack.org) is the best-known self-hosted platform for
SBOM analysis. This page compares what it costs to run it with what nanobom costs, with numbers
measured on one machine. It does not compare features: see
[Is nanobom for you?](https://github.com/AlixANNERAUD/nanobom#is-nanobom-for-you) for that, and
[Dependency-Track compatibility](dependency-track.md) for the part of its API that nanobom
answers.

## Summary

| | nanobom 0.1.4 | Dependency-Track 4.14.8 (API server, frontend, PostgreSQL) | Dependency-Track 5.2.1 (official compose file) |
| --- | --- | --- | --- |
| Containers | 1 | 3 | 3 |
| External database | No. SQLite in a volume. PostgreSQL is optional. | Yes. PostgreSQL is the recommended database. | Yes. The official compose file starts PostgreSQL. |
| Images, compressed download | 26.9 MB | 365.2 MB | 284.7 MB |
| Images, unpacked on disk | 103 MB | 1196 MB | 861 MB |
| Time to ready, empty instance | 1.0 to 4.5 s (median 2.6 s, 5 runs) | 27.3 to 48.5 s (median 37.1 s, 3 runs) | About 40 s (1 run, not repeated) |
| Memory 60 s after ready, empty instance | 5 to 18 MiB (3 to 4 MiB anonymous), 5 runs | 798 to 951 MiB (443 MiB anonymous), 3 runs | Not measured |
| Memory 300 s after ready, empty instance | Not measured | 667 to 717 MiB (486 to 552 MiB anonymous), 3 runs | Not measured |

Dependency-Track also has a single-container image, `dependencytrack/bundled`, with an embedded
H2 database. Its documentation says that this database is "not intended for production use".
Measured with the same method, version 4.14.8 of this image is 231.8 MB compressed and 720 MB
unpacked. It took 35.6 s and 27.6 s to be ready (2 runs). It used 1412 MiB and 773 MiB 60 s after
ready, and 1207 MiB 300 s after ready in the one run that reached that point. A third run was
stopped, because the machine ran out of memory.

The sizes of the images are the sizes of the layers of the `linux/arm64` image. The sums for
`linux/amd64` are within 4% of them. The unpacked size is the one that `docker images` shows.

## What is not measured

- Memory and CPU while uploading and evaluating SBOMs. Every number above is for an empty
  instance that is idle.
- Dependency-Track keeps a local copy of vulnerability databases (the log of 4.14.8 says
  `Initializing NVD mirror` right after start). The time and the disk space of that
  synchronization are not measured. nanobom keeps no copy: it asks the OSV API after each upload
  and every night, so it needs access to the internet at that time (see
  [Run without internet access](../how-to/offline.md)).
- Memory of Dependency-Track 5.2.1 once started, and a second and third run of its start time.
- Whether both tools report the same findings for the same SBOM.
- Behavior with large portfolios. nanobom is not built for them, as the README says.
- Disk space of the volumes after use.
- `linux/amd64`. All runs were on `linux/arm64`.

## Method and machine

| | |
| --- | --- |
| Date | 2026-12-20 |
| Machine | 8 `aarch64` cores, 9.7 GiB of memory, Debian 13, Linux 6.12 |
| Docker | Engine 29.10.1, with the containerd image store |
| Images | `ghcr.io/alixanneraud/nanobom:latest` (0.1.4), `dependencytrack/apiserver:4.14.8`, `dependencytrack/frontend:4.14.8`, `dependencytrack/bundled:4.14.8`, `ghcr.io/dependencytrack/apiserver:5.2.1`, `ghcr.io/dependencytrack/frontend:5.2.1`, `postgres:17-alpine`, `postgres:18-alpine` |
| nanobom | `docker run` with a new volume and the default settings |
| Dependency-Track 4.14.8 | A compose file with the three services and a new volume for each, following its documentation |
| Dependency-Track 5.2.1 | The compose file published at `https://dependencytrack.org/docker-compose.yml` on the same day, with other host ports. It limits the API server to 2 GB of memory. |

The machine was not idle. Other programs ran on it, its load average was between 9 and 16, and
its swap was nearly full. The times to ready are therefore upper bounds, and the memory of the
Java process depends on the memory of the machine, because the Java virtual machine sizes its heap
from it. Run the commands below on your own machine before you rely on these numbers.

How each value was obtained:

- **Compressed size:** the sum of the `size` of the layers in the manifest of the `linux/arm64`
  image, from `docker manifest inspect`.
- **Unpacked size:** the `docker images` column for the image.
- **Time to ready:** the time between the start of the container (or `docker compose up -d`) and
  the first answer `200` of a poll every 100 ms to `/healthz` for nanobom, or to `/health/ready`
  for Dependency-Track 4.14.8. Dependency-Track 5.2.1 has no `/health/ready`: the poll of
  `/api/version` ran every 4 s, so that value has a resolution of 4 s.
- **Memory:** `memory.current` and the `anon` line of `memory.stat` in the control group of each
  container, read from the host after the idle time, summed over the containers. `memory.current`
  includes the file pages that the kernel keeps in memory. `anon` is the memory that the
  processes allocated.

## Reproduce

Time to ready and memory of nanobom:

```sh
docker volume rm -f nanobom-measure
start=$(date +%s.%N)
docker run -d --name nanobom-measure -p 8080:8080 -v nanobom-measure:/data \
  ghcr.io/alixanneraud/nanobom:latest
until curl -fs http://localhost:8080/healthz >/dev/null; do sleep 0.1; done
awk -v a="$start" -v b="$(date +%s.%N)" 'BEGIN { print "ready after", b - a, "s" }'
sleep 60
id=$(docker inspect -f '{{.Id}}' nanobom-measure)
cat /sys/fs/cgroup/system.slice/docker-$id.scope/memory.current
grep '^anon ' /sys/fs/cgroup/system.slice/docker-$id.scope/memory.stat
docker rm -f nanobom-measure && docker volume rm nanobom-measure
```

The path of the control group is the one of `systemd` with cgroup version 2. Without it,
`docker stats --no-stream` shows a close value.

Compressed size of an image:

```sh
docker manifest inspect ghcr.io/alixanneraud/nanobom:latest   # find the digest of linux/arm64
docker manifest inspect ghcr.io/alixanneraud/nanobom@sha256:<digest> | jq '[.layers[].size] | add'
```

For Dependency-Track, download the compose file, change the published ports if they are taken,
and run the same steps against its API server:

```sh
curl -LO https://dependencytrack.org/docker-compose.yml
docker compose up -d
until curl -fs http://localhost:8080/api/version >/dev/null; do sleep 1; done
```
