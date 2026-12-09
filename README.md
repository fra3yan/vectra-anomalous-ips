# Vectra ke Cortex XDR

Mengambil host anomali dari Vectra NDR, mengisolasi endpoint Cortex XDR yang IP-nya juga ada di daftar pantauan, lalu membuka isolasi ketika IP itu sudah tidak anomali.

Python 3.10 atau yang lebih baru, termasuk Python 3.14 di Ubuntu 26.04. Tidak memakai library di luar standar library.

## Alur

Cron hanya memanggil `run.sh`. `run.sh` menjalankan tiga skrip berurutan. Tiap skrip menulis filenya sendiri. Keluaran tiap skrip, termasuk baris yang baru ditulis, masuk ke log harian di folder `logs`.

### Cron

1. `crontab` menjalankan `run.sh` pada jadwal yang ditulis. Path-nya path repo di server.
2. `run.sh` yang menulis `anomalous_ips.txt`, `isolate_list.txt`, dan ketiga log. Cron hanya memicu `run.sh`.
3. `python3 nama-skrip.py` yang dijalankan manual menampilkan keluaran di terminal. Keluaran itu masuk folder `logs` ketika pemanggilnya `run.sh`.

Pakai salah satu jadwal di bawah. Ganti path repo.

```cron
* * * * * /opt/vectra-anomalous-ips/run.sh
*/5 * * * * /opt/vectra-anomalous-ips/run.sh
```

Baris pertama berjalan tiap menit, 1440 kali sehari. Baris kedua berjalan tiap 5 menit, pada menit 0, 5, 10, dan seterusnya, 288 kali sehari.

### Satu jalan `run.sh`

1. `run.sh` mengunci `/tmp/vectra-xdr.lock`. Kalau kunci masih dipegang jalan sebelumnya, ketiga log mendapat baris `skipped, previous run still active`, lalu proses berhenti. Fetch, isolate, dan unisolate tidak dipanggil.
2. Tanggal log dihitung sekali, bentuknya `dd-mm-yyyy`.
3. `fetch_anomalous_ips.py` jalan. Keluarannya masuk `logs/dd-mm-yyyy_anomalous_ips.log`.
4. Kalau fetch gagal karena API Vectra menolak atau `watch_ip.txt` tidak ada, `anomalous_ips.txt` yang lama dibiarkan. Isolate dan unisolate tidak dijalankan.
5. `isolate_xdr_endpoints.py` jalan. Keluarannya masuk `logs/dd-mm-yyyy_isolate.log`.
6. `unisolate_xdr_endpoints.py` jalan. Keluarannya masuk `logs/dd-mm-yyyy_unisolate.log`.

### Isi tiap langkah

**Fetch.** Skrip masuk ke brain, mengambil host yang masih aktif, lalu menyimpan host yang severity-nya ada di `severity_levels` (default `3,4`, yaitu high dan critical) dan IP-nya ada di `watch_ip.txt`. Baris yang diawali `#` tidak dihitung. `anomalous_ips.txt` ditulis ulang. IP yang sudah tidak masuk level itu, atau sudah dihapus dari `watch_ip.txt`, hilang dari file. `watch_ip.txt` yang hanya berisi komentar membuat fetch yang berhasil menulis daftar tanpa IP.

**Isolate.** Hanya IP yang ada di `anomalous_ips.txt` dan `watch_ip.txt` sekaligus yang dicari di Cortex XDR. `watch_ip.txt` dibaca lagi sebelum panggilan isolasi dan sekali lagi sebelum baris baru ditambahkan ke `isolate_list.txt`. Endpoint yang sudah terisolasi dilewati. Baris yang ditulis ke `isolate_list.txt` juga tercetak di log isolate.

**Unisolate.** Endpoint di `isolate_list.txt` yang aksi terakhirnya masih `isolate`, dan IP-nya sudah tidak ada di `anomalous_ips.txt`, dibuka isolasinya. Satu baris `action=unisolate` ditambahkan ke `isolate_list.txt` dan tercetak di log unisolate. Menghapus IP dari `watch_ip.txt` membuat fetch berikutnya mengeluarkan IP itu dari `anomalous_ips.txt`, lalu langkah unisolate melepas endpoint tersebut.

## Skrip

### `fetch_anomalous_ips.py`

Login ke brain Vectra lewat API Client di Configuration, Access, API Clients. Yang dipakai `client_id` dan secret key, bukan nama client. Secret key hanya muncul sekali saat Generate Credentials. Skrip menukarnya di `POST /api/v2.5/oauth2/token`, lalu mengambil host di `GET /api/v2.5/hosts`. Hanya severity yang disebut di `severity_levels` yang disimpan. Brain v2.5 mengirim `t_score` dan `c_score`. Skrip menghitung severity dari skor itu: Critical jika keduanya >= 50, High jika threat >= 50, Medium jika certainty >= 50, selain itu Low.

| Angka | Severity |
| --- | --- |
| 1 | low |
| 2 | medium |
| 3 | high |
| 4 | critical |

Default `3,4`. Hasil itu dipotong lagi dengan `watch_ip.txt`: IP di luar daftar pantauan tidak ditulis. File `anomalous_ips.txt` ditulis ulang setiap jalan yang berhasil. IP yang sudah tidak masuk level itu, atau sudah tidak ada di `watch_ip.txt`, hilang dari file. Kalau API gagal atau `watch_ip.txt` tidak ada, file lama dibiarkan.

### `isolate_xdr_endpoints.py`

Membaca `anomalous_ips.txt` dan `watch_ip.txt`. Hanya IP yang ada di kedua file yang dicari di Cortex XDR lewat `POST /public_api/v1/endpoints/get_endpoint`, lalu diisolasi lewat `POST /public_api/v1/endpoints/isolate`.

`watch_ip.txt` dibaca lagi tepat sebelum permintaan isolasi dan tepat sebelum menulis `isolate_list.txt`. IP di luar daftar pantauan tidak diisolasi dan tidak dicatat. Endpoint yang sudah terisolasi dilewati.

### `unisolate_xdr_endpoints.py`

Membaca `isolate_list.txt`. Endpoint yang aksi terakhirnya masih `isolate`, dan IP-nya sudah tidak ada di `anomalous_ips.txt`, dibuka isolasinya lewat `POST /public_api/v1/endpoints/unisolate`. Setelah berhasil, satu baris `action=unisolate` ditambahkan ke `isolate_list.txt`. Endpoint yang sudah dibuka tidak dipanggil lagi.

### `run.sh`

Menjalankan ketiga skrip dengan `python3`. Satu proses saja yang boleh berjalan. Kalau proses sebelumnya masih aktif, jalan baru mencatat `skipped` lalu berhenti.

Log eksekusi harian ada di folder `logs`:

- `dd-mm-yyyy_anomalous_ips.log`
- `dd-mm-yyyy_isolate.log`
- `dd-mm-yyyy_unisolate.log`

## File

| File | Isi |
| --- | --- |
| `config.ini` | URL brain Vectra, client id, client secret, versi API, level severity |
| `xdr_config.ini` | URL Cortex XDR, API key id, API key, `auth` (`standard` atau `advanced`) |
| `watch_ip.txt` | Satu IP per baris. Hanya IP di file ini yang boleh diisolasi |
| `anomalous_ips.txt` | Host Vectra yang lolos severity dan ada di `watch_ip.txt` |
| `isolate_list.txt` | Riwayat isolasi dan buka isolasi, termasuk `action_id` |
| `logs/` | Log keluaran tiap skrip |

Isi `client_secret` dan `api_key` sebelum menjalankan. Jangan commit file config setelah secret diisi. Role API key XDR harus boleh melakukan Response Action. Sertifikat brain biasanya self-signed: set `insecure = true` di `config.ini` kalau verifikasi sertifikat gagal.

## Instalasi Python di Ubuntu 26.04

Ubuntu 26.04 sudah memakai Python 3.14 sebagai `python3`. Skrip ini memakai interpreter itu. Tidak perlu PPA dan tidak perlu mengganti `/usr/bin/python3`.

```bash
sudo apt update
sudo apt install -y python3
python3 --version
```

Tidak perlu `pip install`. Ketiga skrip hanya memakai standar library.

## Menjalankan

```bash
chmod 600 config.ini xdr_config.ini
chmod +x run.sh
./run.sh
```

Satu per satu, dari folder repo. Urutannya sama: ambil daftar dulu, baru isolasi, baru buka isolasi. Keluaran tampil di terminal, bukan di folder `logs`.

```bash
python3 fetch_anomalous_ips.py
python3 isolate_xdr_endpoints.py
python3 unisolate_xdr_endpoints.py
```

Tiap skrip membaca config di folder yang sama. `fetch_anomalous_ips.py` memakai `config.ini`. Dua skrip XDR memakai `xdr_config.ini`. Jadwal cron ada di bagian Alur di atas.

Pengecekan lokal tanpa memanggil API:

```bash
python3 fetch_anomalous_ips.py --self-check
python3 isolate_xdr_endpoints.py --self-check
python3 unisolate_xdr_endpoints.py --self-check
```

---

# Vectra to Cortex XDR

Pull anomalous hosts from Vectra NDR, isolate the Cortex XDR endpoints whose IP is also on a watch list, then remove the isolation once that IP is no longer anomalous.

Python 3.10 or newer, including Python 3.14 on Ubuntu 26.04. Standard library only.

## Flow

Cron only starts `run.sh`. `run.sh` runs the three scripts in order. Each script writes its own file. Each script's output, including every newly written line, goes to a daily log under `logs`.

### Cron

1. `crontab` starts `run.sh` on the schedule you enter. The path is the repo path on the server.
2. `run.sh` writes `anomalous_ips.txt`, `isolate_list.txt`, and the three logs. Cron only starts `run.sh`.
3. A manual `python3 script.py` prints to the terminal. That output lands in `logs` when `run.sh` is the caller.

Use one of the schedules below. Change the repo path.

```cron
* * * * * /opt/vectra-anomalous-ips/run.sh
*/5 * * * * /opt/vectra-anomalous-ips/run.sh
```

The first line runs every minute, 1440 times a day. The second line runs every 5 minutes, at minute 0, 5, 10, and so on, 288 times a day.

### One `run.sh` pass

1. `run.sh` locks `/tmp/vectra-xdr.lock`. If a previous pass still holds the lock, all three logs get a line `skipped, previous run still active`, and the process exits. Fetch, isolate, and unisolate are not called.
2. The log date is computed once, as `dd-mm-yyyy`.
3. `fetch_anomalous_ips.py` runs. Its output goes to `logs/dd-mm-yyyy_anomalous_ips.log`.
4. If the fetch fails because the Vectra API rejects the call, or because `watch_ip.txt` is missing, the previous `anomalous_ips.txt` stays. Isolate and unisolate do not run.
5. `isolate_xdr_endpoints.py` runs. Its output goes to `logs/dd-mm-yyyy_isolate.log`.
6. `unisolate_xdr_endpoints.py` runs. Its output goes to `logs/dd-mm-yyyy_unisolate.log`.

### What each step does

**Fetch.** The script signs in to the brain, loads active hosts, and keeps a host whose severity is listed in `severity_levels` (default `3,4`, high and critical) and whose IP is in `watch_ip.txt`. A line that starts with `#` is ignored. `anomalous_ips.txt` is rewritten. An IP that no longer matches the level, or that was removed from `watch_ip.txt`, disappears from the file. A `watch_ip.txt` that contains only comments makes a successful fetch write a list with no IPs.

**Isolate.** Only an IP present in both `anomalous_ips.txt` and `watch_ip.txt` is looked up in Cortex XDR. `watch_ip.txt` is read again before the isolate call and once more before a new line is appended to `isolate_list.txt`. An endpoint that is already isolated is skipped. The line written to `isolate_list.txt` is also printed in the isolate log.

**Unisolate.** An endpoint in `isolate_list.txt` whose latest action is still `isolate`, and whose IP is no longer in `anomalous_ips.txt`, is released. An `action=unisolate` line is appended to `isolate_list.txt` and printed in the unisolate log. Removing an IP from `watch_ip.txt` makes the next fetch drop that IP from `anomalous_ips.txt`, and the unisolate step then releases that endpoint.

## Scripts

### `fetch_anomalous_ips.py`

Signs in to the Vectra brain with an API Client from Configuration, Access, API Clients. The script uses the client id and secret key, not the client name. The secret key is shown only once, when you click Generate Credentials. It is exchanged at `POST /api/v2.5/oauth2/token`, then hosts are loaded from `GET /api/v2.5/hosts`. Only severities listed in `severity_levels` are kept. Brain v2.5 returns `t_score` and `c_score`. The script derives severity from those scores: Critical when both are >= 50, High when threat >= 50, Medium when certainty >= 50, otherwise Low.

| Number | Severity |
| --- | --- |
| 1 | low |
| 2 | medium |
| 3 | high |
| 4 | critical |

The default is `3,4`. That result is cut again by `watch_ip.txt`: an IP that is not on the watch list is not written. A successful run rewrites `anomalous_ips.txt`. An IP that no longer matches those levels, or is no longer in `watch_ip.txt`, is dropped from the file. A failed API call, or a missing `watch_ip.txt`, leaves the previous file in place.

### `isolate_xdr_endpoints.py`

Reads `anomalous_ips.txt` and `watch_ip.txt`. Only an IP present in both files is looked up in Cortex XDR with `POST /public_api/v1/endpoints/get_endpoint`, then isolated with `POST /public_api/v1/endpoints/isolate`.

`watch_ip.txt` is read again immediately before the isolate request and again immediately before writing `isolate_list.txt`. An IP that is not on the watch list is not isolated and is not recorded. Endpoints that are already isolated are skipped.

### `unisolate_xdr_endpoints.py`

Reads `isolate_list.txt`. An endpoint whose latest action is still `isolate`, and whose IP is no longer in `anomalous_ips.txt`, is released with `POST /public_api/v1/endpoints/unisolate`. A successful call appends an `action=unisolate` line to `isolate_list.txt`. An endpoint that was already released is not called again.

### `run.sh`

Runs the three scripts with `python3`. Only one run may be active. If a previous run is still going, the new run writes `skipped` and exits.

Daily execution logs are written under `logs`:

- `dd-mm-yyyy_anomalous_ips.log`
- `dd-mm-yyyy_isolate.log`
- `dd-mm-yyyy_unisolate.log`

## Files

| File | Contents |
| --- | --- |
| `config.ini` | Vectra brain URL, client id, client secret, API version, severity levels |
| `xdr_config.ini` | Cortex XDR URL, API key id, API key, `auth` (`standard` or `advanced`) |
| `watch_ip.txt` | One IP per line. Only these IPs may be isolated |
| `anomalous_ips.txt` | Vectra hosts that match the severity and are listed in `watch_ip.txt` |
| `isolate_list.txt` | Isolation and release history, including `action_id` |
| `logs/` | Stdout and stderr from each script |

Fill in `client_secret` and `api_key` before running. Do not commit the config files after the secrets are filled in. The XDR API key role must be allowed to perform Response Actions. Brain certificates are usually self-signed: set `insecure = true` in `config.ini` if certificate verification fails.

## Install Python on Ubuntu 26.04

Ubuntu 26.04 already ships Python 3.14 as `python3`. The scripts use that interpreter. No PPA is required, and `/usr/bin/python3` stays as Ubuntu installed it.

```bash
sudo apt update
sudo apt install -y python3
python3 --version
```

No `pip install` is required. The three scripts use only the standard library.

## Run

```bash
chmod 600 config.ini xdr_config.ini
chmod +x run.sh
./run.sh
```

To run one script at a time, from the repo directory, keep the same order: fetch first, then isolate, then unisolate. Output goes to the terminal, not to the `logs` folder.

```bash
python3 fetch_anomalous_ips.py
python3 isolate_xdr_endpoints.py
python3 unisolate_xdr_endpoints.py
```

Each script reads the config file beside it. `fetch_anomalous_ips.py` uses `config.ini`. The two XDR scripts use `xdr_config.ini`. The cron schedule is in the Flow section above.

Local checks that do not call the APIs:

```bash
python3 fetch_anomalous_ips.py --self-check
python3 isolate_xdr_endpoints.py --self-check
python3 unisolate_xdr_endpoints.py --self-check
```
