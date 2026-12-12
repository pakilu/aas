"""Download EMBER2018 (v2 features), verify it, and create the vectorized files + metadata.

Needs ~20+ GB of free disk. Run once:  python scripts/download_data.py
"""
import argparse
import hashlib
from itertools import chain
import tarfile
import urllib.request
from pathlib import Path

from sklearn.feature_extraction import FeatureHasher

URL = "https://ember.elastic.co/ember_dataset_2018_2.tar.bz2"
SHA256 = "b6052eb8d350a49a8d5a5396fbe7d16cf42848b86ff969b77464434cf2997812"


# EMBER 0.1.0 passes a single string as one FeatureHasher sample for the PE
# entry-point name. Older scikit-learn treated that string as an iterable of
# characters; newer versions reject it as ambiguous. Convert it explicitly to
# a character list to preserve the old feature calculation. This patch is
# intentionally active at module import time because Windows multiprocessing
# imports this script in each spawned worker process.
_feature_hasher_transform = FeatureHasher.transform


def _feature_hasher_transform_compat(self, raw_X):
    if self.input_type == "string":
        raw_X = iter(raw_X)
        try:
            first = next(raw_X)
        except StopIteration:
            return _feature_hasher_transform(self, ())
        if isinstance(first, str):
            first = list(first)
        raw_X = chain((first,), raw_X)
    return _feature_hasher_transform(self, raw_X)


FeatureHasher.transform = _feature_hasher_transform_compat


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
            t.extractall(out, filter="data")

    import ember  # only needed here

    vectorized_files = [
        data_dir / f"{prefix}_{subset}.dat"
        for subset in ("train", "test")
        for prefix in ("X", "y")
    ]
    completion_marker = data_dir / ".vectorized_v2_complete"
    if not completion_marker.exists() or not all(path.exists() for path in vectorized_files):
        print("Vectorizing EMBER v2 features (slow; this may take a long time)...")
        ember.create_vectorized_features(str(data_dir))
        completion_marker.write_text("EMBER2018 feature version 2 vectorization completed.\n")
    else:
        print("Complete vectorized feature files found; skipping vectorization.")

    metadata_path = data_dir / "metadata.csv"
    if not metadata_path.exists():
        ember.create_metadata(str(data_dir))
    else:
        print("metadata.csv already exists; skipping metadata generation.")
    print("Done:", data_dir)


if __name__ == "__main__":
    main()
