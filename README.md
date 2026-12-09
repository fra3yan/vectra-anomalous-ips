# Vectra ke Cortex XDR

Mengambil host anomali dari Vectra NDR, mengisolasi endpoint Cortex XDR yang IP-nya juga ada di daftar pantauan, lalu membuka isolasi ketika IP itu sudah tidak anomali.

Python 3.10. Tidak memakai library di luar standar library. Dijalankan di Ubuntu.

## Alur

1. `fetch_anomalous_ips.py` menulis ulang `anomalous_ips.txt` dari Vectra.
2. `isolate_xdr_endpoints.py` mengisolasi IP yang ada di `anomalous_ips.txt` dan `watch_ip.txt`.
3. `unisolate_xdr_endpoints.py` membuka isolasi IP yang tercatat di `isolate_list.txt` tetapi sudah tidak ada di `anomalous_ips.txt`.

`run.sh` menjalankan ketiganya berurutan. Kalau pengambilan dari Vectra gagal, isolasi dan buka isolasi tidak dijalankan.

## Skrip

### `fetch_anomalous_ips.py`

Login ke Vectra dengan OAuth2 (`client_id` dan `client_secret` di `config.ini`), lalu mengambil host yang masih punya deteksi aktif. Hanya severity yang disebut di `severity_levels` yang disimpan.

| Angka | Severity |
| --- | --- |
| 1 | low |
| 2 | medium |
| 3 | high |
| 4 | critical |

Default `3,4`. File `anomalous_ips.txt` ditulis ulang setiap jalan yang berhasil. IP yang sudah tidak masuk level itu hilang dari file. Kalau API gagal, file lama dibiarkan.

### `isolate_xdr_endpoints.py`

Membaca `anomalous_ips.txt` dan `watch_ip.txt`. Hanya IP yang ada di kedua file yang dicari di Cortex XDR lewat `POST /public_api/v1/endpoints/get_endpoint`, lalu diisolasi lewat `POST /public_api/v1/endpoints/isolate`.

`watch_ip.txt` dibaca lagi tepat sebelum permintaan isolasi dan tepat sebelum menulis `isolate_list.txt`. IP di luar daftar pantauan tidak diisolasi dan tidak dicatat. Endpoint yang sudah terisolasi dilewati.

### `unisolate_xdr_endpoints.py`

Membaca `isolate_list.txt`. Endpoint yang aksi terakhirnya masih `isolate`, dan IP-nya sudah tidak ada di `anomalous_ips.txt`, dibuka isolasinya lewat `POST /public_api/v1/endpoints/unisolate`. Setelah berhasil, satu baris `action=unisolate` ditambahkan ke `isolate_list.txt`. Endpoint yang sudah dibuka tidak dipanggil lagi.

### `run.sh`

Menjalankan ketiga skrip dengan `python3.10`. Satu proses saja yang boleh berjalan. Kalau proses sebelumnya masih aktif, jalan baru mencatat `skipped` lalu berhenti.

Log eksekusi harian ada di folder `logs`:

- `dd-mm-yyyy_anomalous_ips.log`
- `dd-mm-yyyy_isolate.log`
- `dd-mm-yyyy_unisolate.log`

## File

| File | Isi |
| --- | --- |
| `config.ini` | URL Vectra, client id, client secret, level severity |
| `xdr_config.ini` | URL Cortex XDR, API key id, API key, `auth` (`standard` atau `advanced`) |
| `watch_ip.txt` | Satu IP per baris. Hanya IP di file ini yang boleh diisolasi |
| `anomalous_ips.txt` | Hasil Vectra. Dibuat ulang tiap pengambilan berhasil |
| `isolate_list.txt` | Riwayat isolasi dan buka isolasi, termasuk `action_id` |
| `logs/` | Log keluaran tiap skrip |

Isi `client_secret` dan `api_key` sebelum menjalankan. Jangan commit file config setelah secret diisi. Role API key XDR harus boleh melakukan Response Action.

## Instalasi Python di Ubuntu 26.04

Ubuntu 26.04 memakai Python 3.14 sebagai `python3`. Skrip ini dijalankan dengan `python3.10`, yang dipasang dari PPA Deadsnakes di samping Python bawaan. Jangan mengganti `/usr/bin/python3`.

```bash
sudo apt update
sudo apt install -y software-properties-common
sudo add-apt-repository -y ppa:deadsnakes/ppa
sudo apt update
sudo apt install -y python3.10
python3.10 --version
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
python3.10 fetch_anomalous_ips.py
python3.10 isolate_xdr_endpoints.py
python3.10 unisolate_xdr_endpoints.py
```

Tiap skrip membaca config di folder yang sama. `fetch_anomalous_ips.py` memakai `config.ini`. Dua skrip XDR memakai `xdr_config.ini`.

Cron per menit, sesuaikan path repo:

```cron
* * * * * /opt/vectra-anomalous-ips/run.sh
```

Pengecekan lokal tanpa memanggil API:

```bash
python3.10 fetch_anomalous_ips.py --self-check
python3.10 isolate_xdr_endpoints.py --self-check
python3.10 unisolate_xdr_endpoints.py --self-check
```

---

# Vectra to Cortex XDR

Pull anomalous hosts from Vectra NDR, isolate the Cortex XDR endpoints whose IP is also on a watch list, then remove the isolation once that IP is no longer anomalous.

Python 3.10. Standard library only. Meant to run on Ubuntu.

## Flow

1. `fetch_anomalous_ips.py` rewrites `anomalous_ips.txt` from Vectra.
2. `isolate_xdr_endpoints.py` isolates IPs that are in both `anomalous_ips.txt` and `watch_ip.txt`.
3. `unisolate_xdr_endpoints.py` removes isolation for IPs recorded in `isolate_list.txt` that are no longer in `anomalous_ips.txt`.

`run.sh` runs the three steps in that order. If the Vectra fetch fails, isolate and unisolate do not run.

## Scripts

### `fetch_anomalous_ips.py`

Signs in to Vectra with OAuth2 (`client_id` and `client_secret` in `config.ini`) and loads hosts that still have active detections. Only severities listed in `severity_levels` are kept.

| Number | Severity |
| --- | --- |
| 1 | low |
| 2 | medium |
| 3 | high |
| 4 | critical |

The default is `3,4`. A successful run rewrites `anomalous_ips.txt`. An IP that no longer matches those levels is dropped from the file. A failed API call leaves the previous file in place.

### `isolate_xdr_endpoints.py`

Reads `anomalous_ips.txt` and `watch_ip.txt`. Only an IP present in both files is looked up in Cortex XDR with `POST /public_api/v1/endpoints/get_endpoint`, then isolated with `POST /public_api/v1/endpoints/isolate`.

`watch_ip.txt` is read again immediately before the isolate request and again immediately before writing `isolate_list.txt`. An IP that is not on the watch list is not isolated and is not recorded. Endpoints that are already isolated are skipped.

### `unisolate_xdr_endpoints.py`

Reads `isolate_list.txt`. An endpoint whose latest action is still `isolate`, and whose IP is no longer in `anomalous_ips.txt`, is released with `POST /public_api/v1/endpoints/unisolate`. A successful call appends an `action=unisolate` line to `isolate_list.txt`. An endpoint that was already released is not called again.

### `run.sh`

Runs the three scripts with `python3.10`. Only one run may be active. If a previous run is still going, the new run writes `skipped` and exits.

Daily execution logs are written under `logs`:

- `dd-mm-yyyy_anomalous_ips.log`
- `dd-mm-yyyy_isolate.log`
- `dd-mm-yyyy_unisolate.log`

## Files

| File | Contents |
| --- | --- |
| `config.ini` | Vectra URL, client id, client secret, severity levels |
| `xdr_config.ini` | Cortex XDR URL, API key id, API key, `auth` (`standard` or `advanced`) |
| `watch_ip.txt` | One IP per line. Only these IPs may be isolated |
| `anomalous_ips.txt` | Vectra result. Replaced on each successful fetch |
| `isolate_list.txt` | Isolation and release history, including `action_id` |
| `logs/` | Stdout and stderr from each script |

Fill in `client_secret` and `api_key` before running. Do not commit the config files after the secrets are filled in. The XDR API key role must be allowed to perform Response Actions.

## Install Python on Ubuntu 26.04

Ubuntu 26.04 ships Python 3.14 as `python3`. These scripts run with `python3.10`, installed from the Deadsnakes PPA beside the system Python. Do not replace `/usr/bin/python3`.

```bash
sudo apt update
sudo apt install -y software-properties-common
sudo add-apt-repository -y ppa:deadsnakes/ppa
sudo apt update
sudo apt install -y python3.10
python3.10 --version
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
python3.10 fetch_anomalous_ips.py
python3.10 isolate_xdr_endpoints.py
python3.10 unisolate_xdr_endpoints.py
```

Each script reads the config file beside it. `fetch_anomalous_ips.py` uses `config.ini`. The two XDR scripts use `xdr_config.ini`.

A one-minute cron entry, with the repo path adjusted:

```cron
* * * * * /opt/vectra-anomalous-ips/run.sh
```

Local checks that do not call the APIs:

```bash
python3.10 fetch_anomalous_ips.py --self-check
python3.10 isolate_xdr_endpoints.py --self-check
python3.10 unisolate_xdr_endpoints.py --self-check
```
