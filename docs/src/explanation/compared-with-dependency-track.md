# Compared with Dependency-Track

[OWASP Dependency-Track](https://dependencytrack.org) is a self-hosted platform for SBOM
analysis. This page compares what it costs to run it with what nanobom costs, with numbers
measured on one machine. It does not compare features, except in
[What Dependency-Track does better](#what-dependency-track-does-better). For the choice between
the two, see
[Is nanobom for you?](https://github.com/AlixANNERAUD/nanobom#is-nanobom-for-you). For the part of
the Dependency-Track API that nanobom answers, see
[Dependency-Track compatibility](dependency-track.md).

## Which Dependency-Track

Dependency-Track 4.14.8 is "the final release of Dependency-Track v4", in the words of its
[change log](https://docs.dependencytrack.org/changelog/). Version 4 has reached end of life, and
there is no in-place upgrade from version 4 to version 5. Version 5 documents a migration tool,
`v4-migrator`, that copies the data of a version 4 instance. Version 5 is the current version: its
latest release is 5.2.3, from 2026-12-09, and the official quickstart compose file pins 5.2.1.

This page measures both. The measurements of 4.14.8 are the most complete. The measurements of
5.2.1 are partial, and each partial value says so.

## Summary

| | nanobom 0.2.2 | Dependency-Track 5.2.1 (quickstart compose file, PostgreSQL 18) | Dependency-Track 4.14.8, final v4 (API server, frontend, PostgreSQL 17) |
| --- | --- | --- | --- |
| Containers | 1 | 3 | 3 |
| External database | No. SQLite in a volume. PostgreSQL is optional. | Yes. The compose file starts PostgreSQL. | Yes. PostgreSQL is the recommended database. |
| Images, compressed download | 28.9 MB | 284.6 MB | 365.2 MB |
| Images, unpacked | 76.5 MB | 546.6 MB | 755.5 MB |
| Time to ready, empty instance | 0.4 to 1.3 s (median 0.4 s, 5 runs) | About 40 s (1 run, not repeated) | 27.3 to 48.5 s (median 37.1 s, 3 runs) |
| Memory 60 s after ready, empty instance | 6.5 to 8.9 MiB (4.5 to 4.9 MiB anonymous), 5 runs | Not measured | 798 to 951 MiB, 3 runs (443 MiB anonymous; the values of each run were not kept) |
| Memory 300 s after ready, empty instance | Not measured | Not measured | 667 to 717 MiB (486 to 552 MiB anonymous), 3 runs |

The two tools were measured at different loads of the machine. At the load of the Dependency-Track
runs, nanobom 0.1.4 was ready after 1.0 to 4.5 s: see [Method and machine](#method-and-machine).

The sizes are those of the `linux/arm64` images. On `linux/amd64`, the compressed downloads are
29.7 MB for nanobom, 286.9 MB for Dependency-Track 5.2.1 and 367.0 MB for Dependency-Track
4.14.8. The unpacked sizes for `linux/amd64` are not measured.

Dependency-Track 4 also has a single-container image, `dependencytrack/bundled`, with an embedded
H2 database. Its documentation says that this database is "not intended for production use".
Version 5 has no equivalent image, and this image receives no further updates. Version 4.14.8 of
the image is 231.8 MB compressed and 441.2 MB unpacked. It took 35.6 s and 27.6 s to be
ready (2 runs). It used 1412 MiB and 773 MiB 60 s after ready, and 1207 MiB 300 s after ready in
the one run that reached that point. A third run was stopped, because the machine ran out of
memory.

### What the documentation asks for

| | API server | Frontend |
| --- | --- | --- |
| Dependency-Track 4, minimum | 2 GB of memory, 2 CPU cores | 128 MB of memory, 0.5 CPU core |
| Dependency-Track 4, recommended | 8 GB of memory, 4 CPU cores | 512 MB of memory, 1 CPU core |
| Dependency-Track 5, starting point | 2 GB of memory and 4 CPU cores for each instance | Not given |

These are the values of the pages
[Deploying Docker Container](https://docs.dependencytrack.org/getting-started/deploy-docker/)
(version 4) and
[Deploying to production](https://dependencytrack.github.io/docs/next/guides/administration/deploying-to-production/)
(version 5). The version 5 page also gives a starting point of 8 GB of memory and 4 CPU cores for
the PostgreSQL server, and says to go no lower than 4 GB and 2 cores, even for evaluation.
nanobom used 6.5 to 8.9 MiB of memory when idle in the runs above. Idle memory is not the memory
that a large portfolio needs: that is not measured for either tool.

## What Dependency-Track does better

Each point comes from the documentation of Dependency-Track. nanobom does less on purpose.

- **More sources of vulnerability data.** Its documentation lists the National Vulnerability
  Database (NVD), GitHub Advisories, OSV, Snyk, Trivy, Sonatype OSS Index and VulnDB from Risk
  Based Security. nanobom uses OSV, and three sources of exploitation data: CISA KEV, FIRST EPSS and
  the European Vulnerability Database (EUVD) of ENISA, the cybersecurity agency of the European
  Union. Dependency-Track also uses EPSS, version 4.14.8 included. Version 5.1 and later also
  mirrors KEV catalogs.
- **Components without a package URL.** The NVD describes affected products as CPE names, and the
  internal analyzer matches by CPE and by package URL. A component that has a CPE and no package
  URL can have findings. nanobom matches package URLs only, as
  [the introduction](../introduction.md) says.
- **A local mirror.** Dependency-Track copies the data of the sources into its own database. The
  internal analyzer reads only that copy and makes no outbound call during analysis, so an
  analysis does not depend on a source being reachable at that moment. nanobom asks OSV after
  each upload and every night.
- **A policy engine and license compliance.** It has global and per-project policies for
  security, license and operational risk, and it tracks the licenses of components.
- **Metrics for components, projects and the portfolio**, and an audit workflow for triage.
- **Many integrations.** Notifications to Slack, Microsoft Teams, Mattermost, webhooks, email and
  Jira. Native support for Kenna Security, Fortify SSC, ThreadFix and DefectDojo. Sign-in with
  OpenID Connect, LDAP and Active Directory.
- **A mature project.** It is an OWASP project, and its OWASP page says that more than 20,000
  organizations use it.

Sources:
[version 4 introduction](https://docs.dependencytrack.org/),
[about vulnerability data sources](https://dependencytrack.github.io/docs/next/concepts/about-vulnerability-data-sources/),
[vulnerability analyzers](https://dependencytrack.github.io/docs/next/reference/analyzers/) and
[its OWASP page](https://owasp.org/www-project-dependency-track/).

## What is not measured

- Memory and CPU while uploading and evaluating SBOMs. Every number above is for an empty
  instance that is idle.
- The time and the disk space of the synchronization of the vulnerability data of Dependency-Track,
  which the NVD datasource documentation
  [describes](https://docs.dependencytrack.org/datasources/nvd/) as a full mirror, kept up to date
  every day. nanobom keeps no mirror of the vulnerability database: it asks the OSV API after each
  upload and every night, and it caches the advisory details. It calls CISA, ENISA and FIRST
  for exploitation data. It needs access to the internet at that time (see
  [Run without internet access](../how-to/offline.md)).
- Memory of Dependency-Track 5.2.1 once started, and a second and third run of its start time.
- Whether both tools report the same findings for the same SBOM.
- Behavior with large portfolios. nanobom is not built for them, as the README says.
- Disk space of the volumes after use.
- `linux/amd64`. All runs were on `linux/arm64`.

## Method and machine

| | |
| --- | --- |
| Date | nanobom: 2026-12-25. Dependency-Track: 2026-12-20, with the unpacked sizes, the `linux/amd64` sizes and the check of the reconstruction from 2026-12-21. |
| Machine | 8 `aarch64` cores, 9.7 GiB of memory, Debian 13, Linux 6.12 |
| Docker | Engine 29.10.1, with the containerd image store |
| Images | `ghcr.io/alixanneraud/nanobom:0.2.2`, `dependencytrack/apiserver:4.14.8`, `dependencytrack/frontend:4.14.8`, `dependencytrack/bundled:4.14.8`, `ghcr.io/dependencytrack/apiserver:5.2.1`, `ghcr.io/dependencytrack/frontend:5.2.1`, `postgres:17-alpine`, `postgres:18-alpine` |
| nanobom | `docker run` with a new volume and the default settings. Five instances started one after the other. The earlier ones kept running, idle, while the next ones started. |
| Dependency-Track 4.14.8 | [`examples/comparison/compose-dependency-track-4.yaml`](https://github.com/AlixANNERAUD/nanobom/blob/main/examples/comparison/compose-dependency-track-4.yaml), with PostgreSQL 17 (see the note below) |
| Dependency-Track 5.2.1 | The quickstart compose file of its documentation, with PostgreSQL 18, with other host ports. It limits the API server to 2 GB of memory. |

The compose file of Dependency-Track 4.14.8 is a reconstruction. The file that produced the
numbers above was not kept. The reconstruction follows the documentation of version 4, limits the
API server to 2 GB of memory (the documented minimum) and uses PostgreSQL 17. The compose file
in the version 4 documentation sets a limit of 12288 MiB and a reservation of 8192 MiB, so the
reconstruction is smaller than that file. The limit of the
original file is not known, and the Java virtual machine sizes its heap from the limit. One check
of the reconstruction, on 2026-12-21 and on the same machine, gave different numbers: ready after
50.9 s, 1411 MiB of memory 60 s after ready (517 MiB anonymous) and 1063 MiB 300 s after ready
(634 MiB anonymous). The load average was 15 to 16. Treat the memory of Dependency-Track 4.14.8 in
the table as measured with an unknown limit.

The compose file of Dependency-Track 5.2.1 is the one that `https://dependencytrack.org/docker-compose.yml`
served on 2026-12-20. On 2026-12-21, that address still pointed to version 5.2.1, and it can change. Use the
file of the version that you want to measure. The file for 5.2.1 is
[`docker-compose.quickstart.yml`](https://raw.githubusercontent.com/DependencyTrack/docs/main/docs/tutorials/docker-compose.quickstart.yml)
of the documentation repository.

The machine was not idle: other programs ran on it. For Dependency-Track, its load average was
between 9 and 16, and its swap was nearly full. The times of Dependency-Track are therefore upper
bounds.

For nanobom 0.2.2, the load average was about 4, and about 1.5 GB of the 9 GB of swap was in use.
These times are not measured under the same conditions as those of Dependency-Track. nanobom 0.1.4 was
measured on 2026-12-20 at the higher load: it was ready after 1.0 to 4.5 s (median 2.6 s, 5 runs) and
used 5 to 18 MiB of memory.

The memory of the Java process depends on the memory of the machine, because the Java virtual
machine sizes its heap from it. Run the commands below on your own machine before you rely on these numbers.

How each value was obtained:

- **Compressed size:** the sum of the `size` of the layers in the manifest of the platform's
  image, from `docker manifest inspect`. For 5.2.1 the sum is 284,646,882 bytes.
- **Unpacked size:** the number of bytes of `docker export` of a container that was created and
  never started (`docker create`, then `docker export <container> | wc -c`). It counts the files
  of the image and the headers of the archive. The column `DISK USAGE` of `docker images` is
  larger, because with the containerd image store it counts the compressed layers and the
  unpacked layers.
- **Time to ready:** the time between the start of the container (or `docker compose up -d`) and
  the first answer `200` of a poll every 100 ms to `/healthz` for nanobom, or to `/health/ready`
  for Dependency-Track 4.14.8. Dependency-Track 5 serves `/health/live`, `/health/ready` and
  `/health/started` on port 9000, which its
  [documentation](https://dependencytrack.github.io/docs/next/guides/administration/configuring-observability/)
  describes. The quickstart compose file does not publish port 9000, so the poll of
  Dependency-Track 5.2.1 used `/api/version` on port 8080, every 4 s. That value has a resolution
  of 4 s.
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
  ghcr.io/alixanneraud/nanobom:0.2.2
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

Time to ready of Dependency-Track 4.14.8, from the root of the repository. The API server
answers on port 8081:

```sh
start=$(date +%s.%N)
docker compose -f examples/comparison/compose-dependency-track-4.yaml up -d
until curl -fs http://localhost:8081/health/ready >/dev/null; do sleep 0.1; done
awk -v a="$start" -v b="$(date +%s.%N)" 'BEGIN { print "ready after", b - a, "s" }'
```

For memory, read `memory.current` and `anon` of each container of the stack, as above, and add the
three containers. Remove the stack with `docker compose -f ... down -v`.

Time to ready of Dependency-Track 5.2.1. Download the compose file, change the published ports if
they are taken, and poll the API server:

```sh
curl -LO https://raw.githubusercontent.com/DependencyTrack/docs/main/docs/tutorials/docker-compose.quickstart.yml
docker compose -f docker-compose.quickstart.yml up -d
until curl -fs http://localhost:8080/api/version >/dev/null; do sleep 4; done
```

Compressed size of an image:

```sh
docker manifest inspect ghcr.io/alixanneraud/nanobom:0.2.2   # find the digest of linux/arm64
docker manifest inspect ghcr.io/alixanneraud/nanobom@sha256:<digest> | jq '[.layers[].size] | add'
```

Unpacked size of an image:

```sh
container=$(docker create ghcr.io/alixanneraud/nanobom:0.2.2)
docker export "$container" | wc -c
docker rm "$container"
```
