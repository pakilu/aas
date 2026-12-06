"""Download EMBER2018 (v2 features), verify it, and create the vectorized files + metadata.

Needs ~20+ GB of free disk. Run once:  python scripts/download_data.py
"""
import argparse
import hashlib
import tarfile
import urllib.request
from pathlib import Path

URL = "https://ember.elastic.co/ember_dataset_2018_2.tar.bz2"
SHA256 = "b6052eb8d350a49a8d5a5396fbe7d16cf42848b86ff969b77464434cf2997812"


def sha256sum(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    tarball = out / "ember_dataset_2018_2.tar.bz2"

    if not tarball.exists():
        print("Downloading", URL)
        urllib.request.urlretrieve(URL, tarball)
    if sha256sum(tarball) != SHA256:
        raise SystemExit("Checksum mismatch: delete the file and download again.")

    data_dir = out / "ember2018"
    if not data_dir.exists():
        print("Extracting...")
        with tarfile.open(tarball, "r:bz2") as t:
            t.extractall(out)

    import ember  # only needed here

    print("Vectorizing (slow, run once)...")
    ember.create_vectorized_features(str(data_dir))
    ember.create_metadata(str(data_dir))
    print("Done:", data_dir)


if __name__ == "__main__":
    main()
