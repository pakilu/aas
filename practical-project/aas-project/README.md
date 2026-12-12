# Passive Malware Detection on EMBER2018: Time-Based Evaluation and Feature-Level Import-Injection

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)
![Python](https://img.shields.io/badge/Python-3.12.10%20tested-blue)

## Authors

| Name | Student number | E-mail |
|:--|:--|:--|
| Pärli Kilusk | 138131 | parli.kilusk@ua.pt |

Course: Aprendizagem Aplicada à Segurança (AAS), Universidade de Aveiro. Project: 1. Team name: 138131.

## 1. Abstract

This project evaluates passive detection of malicious Windows Portable Executable (PE) files using static features from EMBER2018. It compares logistic regression and LightGBM using byte-statistical features, structural features, and their combination, with a majority-class baseline. We deduplicated samples, kept known AVClass families together in development splits, and evaluated on later test months after removing test samples from development families. At a validation-selected threshold targeting at most 1% false-positive rate, LightGBM with combined features achieved test ROC-AUC 0.9306, PR-AUC 0.3629, recall 0.4607, and precision 0.3057. The test set contained 1,042 malicious files among 101,024 total, so precision and PR-AUC reflect a malware prevalence of about 1.03%. Recall declined from 0.4896 in November to 0.4468 in December. In a feature-level import-injection experiment, combined-model recall fell to 0.2294 after 50 bins were perturbed and to 0.0048 after 400. These perturbations modify feature vectors rather than real PE files. Batch model scoring averaged 0.0121 milliseconds per sample; feature extraction was excluded. The results therefore characterize this benchmark protocol, not real-world executable evasion or deployment performance.

## 2. Introduction and Threat Model

* **Problem:** classify a Windows PE file as malicious or benign without executing it, using only static features.
* **Threat model:**
  * *Attacker:* a malware author who knows static ML detectors exist and wants a working sample to go undetected.
  * *Knowledge:* knows what typical benign software looks like (imports, strings), but has no access to the model or its scores (black-box).
  * *Capabilities:* the threat model allows adding content that preserves file functionality (such as imports, bytes, or strings), but this project tests only a feature-level approximation of adding imports. It does not construct or execute modified PE files.
  * *Error costs:* this is an endpoint or email-gateway pre-filter. A false negative allows malware through and is the more serious security cost; a false positive blocks legitimate software and creates operational/support cost. The operating point is therefore fixed at **at most 1% false positive rate** on validation data, while recall is maximised under that constraint.
* **Objectives:** (1) a family-aware temporal evaluation; (2) comparison of two feature sets and two model families; (3) measurement of performance drift over time; and (4) measurement of feature-level import-injection evasion.

## 3. Related Work

The project follows the EMBER benchmark of Anderson and Roth (2018), uses LightGBM as a strong tabular baseline, and contrasts engineered PE features with byte-statistics features. The threat-model discussion is also informed by Raff et al. (2018), *Malware Detection by Eating a Whole EXE*. This project adds family-aware temporal evaluation and a feature-level import-injection experiment rather than claiming a valid modified-PE attack.

## 4. Data and Method

* **Data:** EMBER2018 feature version 2. The archive contains about 1.1 million records; this experiment starts with 600,000 labelled official training rows and 200,000 labelled official test rows. Unlabelled rows (label -1) are excluded. Each PE is represented by 2,381 extracted features; the raw PE binaries are not included in the vectorized dataset used here.
* **Split (time-based and family-aware):**
  * duplicate SHA-256 hashes and identical feature vectors are removed before splitting; exact test/development duplicates are excluded;
  * known AVClass families in the official training subset are kept wholly in train or validation. Families observed in the final two training months (September–October 2018) are assigned to validation, including earlier observations of those families. Other known families remain in train. Samples without a usable AVClass family label are treated as individual groups;
  * the official test months are November–December 2018. Test rows with known families also present in development are removed to prevent family overlap. This removed 98,915 of 199,939 deduplicated test rows, leaving a test set with a much lower malicious prevalence than the original benchmark;
  * the final training sample is capped at 200,000 rows and validation at 50,000 rows, using seed 42. The final counts are:

| Split | Benign | Malicious | Total | Observed months |
|:--|--:|--:|--:|:--|
| Train | 188,105 | 11,895 | 200,000 | 2006-12–2018-08 |
| Validation | 8,182 | 41,818 | 50,000 | 2018-01–2018-10 |
| Test | 99,982 | 1,042 | 101,024 | 2018-11–2018-12 |

  * thresholds, model selection, and LightGBM early stopping use validation only; test results are not used to select the model or thresholds.
* **Features:** EMBER's vectorizer. We group them in two sets:
  * **A (header/structural, 1869 features):** string statistics, general file info, PE header, sections, hashed imports, exports, data directories;
  * **B (byte-level, 512 features):** byte histogram and byte-entropy histogram;
  * **AB:** both (2381 features).
* **Models:** majority-class baseline; logistic regression (standardised, AB); LightGBM on A, B and AB.
* **Operating point:** each model's score threshold is selected on validation so that empirical FPR is at most 1%. The achieved validation FPR was 0.9778% for each model. Test FPR can differ and is reported below.

## 5. Results

Test set: 101,024 rows from November–December 2018 after deduplication and filtering known development-family overlaps. It contains 99,982 benign and 1,042 malicious rows (1.03% malicious). All thresholds were fixed using validation data.

| Model | Features | Precision | Recall | F1 | ROC-AUC | PR-AUC | Test FPR |
|:--|:--:|--:|--:|--:|--:|--:|--:|
| Majority baseline | — | 0.0000 | 0.0000 | 0.0000 | 0.5000 | 0.0103 | 0.0000 |
| Logistic regression | AB | 0.1934 | 0.2188 | 0.2053 | 0.8165 | 0.1014 | 0.0095 |
| LightGBM | A | 0.2998 | 0.4607 | 0.3632 | 0.9229 | 0.3456 | 0.0112 |
| LightGBM | B | 0.1886 | 0.2284 | 0.2066 | 0.8674 | 0.1343 | 0.0102 |
| **LightGBM** | **AB** | **0.3057** | **0.4607** | **0.3675** | **0.9306** | **0.3629** | **0.0109** |

The majority baseline predicts every file as benign. The combined-feature LightGBM was selected as best by validation PR-AUC, not by test performance. Its test confusion matrix is TN=98,892, FP=1,090, FN=562, TP=480. Thus it detected 480 of 1,042 malicious test samples at this operating point, while also flagging 1,090 benign samples. The test prevalence is only 1.03%, so precision and PR-AUC should be interpreted in that context; the PR-AUC baseline for a non-informative ranking is approximately the positive-class prevalence (0.0103). The reported PR-AUC is scikit-learn's average precision score.

* **Confusion matrix:**
  ![Confusion matrix for LightGBM AB on the test set](results/confusion_matrix.png)
* **Feature importance:**
  ![LightGBM AB gain share by feature group](results/feature_importance_groups.png)
  The largest gain shares are byte histogram (20.5%), strings (14.6%), PE header (14.5%), byte-entropy histogram (13.9%), and data directories (12.5%). No single group accounts for most of the model's total gain; gain importance is descriptive and does not establish that a feature group causes correct predictions.
* **Error analysis:** `results/errors_false_positives.csv` and `results/errors_false_negatives.csv` contain the 30 highest-scoring false positives and 30 lowest-scoring false negatives for the selected model, with hashes, month, score, file size, and available AVClass label. Examples are shown below; abbreviated hashes can be matched to the full hashes in those CSVs.

| Error | SHA-256 prefix | Month | Score | File size | AVClass |
|:--|:--|:--|--:|--:|:--|
| False positive | `3cb012ab479f` | 2018-12 | 0.9802 | 420,753 B | unavailable |
| False positive | `fc7acee77aa8` | 2018-11 | 0.9771 | 1,662,539 B | unavailable |
| False negative | `7d366e668eca` | 2018-12 | 0.0002 | 184,632 B | unavailable |
| False negative | `47cde865e275` | 2018-11 | 0.0012 | 114,133 B | genericrxgm |

  In these selected examples, false-positive sizes range from about 9 KB to 1.75 MB (median about 537 KB); all 30 have a blank AVClass field. False-negative sizes range from about 25 KB to 3.77 MB (median about 70 KB), and 9 of 30 have an AVClass label. These observations do not establish why a file was misclassified, and the feature dataset does not include binaries for functional inspection. Operationally, false positives can block legitimate files, while false negatives allow malware through; at the selected threshold the test set contains 1,090 false positives and 562 false negatives.
* **Cost:** the model uses 2,381 features per file. `results/summary.json` reports 0.0121 ms per sample for batch prediction over the test matrix. This is model-scoring time only: EMBER feature extraction, file I/O, and single-file latency are not measured. Record the CPU and RAM used when reporting this timing.

## 6. Attack or Defence

* **Distribution shift:** at the fixed threshold, best-model recall was 0.6037 in September (FPR 0.0067; n=9,121), 0.5789 in October (FPR 0.0124; n=12,777), 0.4896 in November (FPR 0.0111; n=50,336), and 0.4468 in December (FPR 0.0107; n=50,688). This is a decline in recall from validation to the later test months, while test FPR remains near 1%. Earlier validation months have blank FPR values because those months contain no benign validation samples; they should not be interpreted as zero FPR. Monthly values are in `results/drift_by_month.csv`.
  ![Monthly recall and false-positive rate at the fixed threshold](results/drift_by_month.png)
* **Feature-level import-injection evasion:** bins were selected using the training data only, based on their higher prevalence in benign samples, and the chosen import-bin values were incremented for each malicious test vector. For LightGBM AB, recall was 0.4607 with no perturbation, 0.4443 at 10 bins, 0.4060 at 25, 0.2294 at 50, 0.1286 at 100, 0.0605 at 200, and 0.0048 at 400. The byte-only model remains unchanged by construction because its features exclude imports. This is a feature-space stress test, not a validated, functionality-preserving modification of a real PE file; no executable was modified or run.
  ![Recall under feature-level import-bin perturbation](results/evasion_import_injection.png)

## 7. Conclusion and Future Work

The combined-feature LightGBM gave the strongest ranking performance (test ROC-AUC 0.9306 and PR-AUC 0.3629) and achieved 46.1% recall at about a 1% false-positive rate. Its 30.6% precision must be read alongside the test prevalence of 1.03%; it is not evidence that the detector would have the same precision in another deployment population. Recall also declined from November to December, and the feature-level import perturbation substantially reduced recall. The study is limited by the age of EMBER2018, the family-overlap filtering that leaves only 1,042 malicious test samples, use of precomputed features rather than raw binaries, and an evasion experiment that does not validate real-file functionality. Future work should test a separately pre-specified family-disjoint protocol with adequate malicious training and test counts, inspect real PE modifications in a safe analysis environment, and evaluate newer data.

## Installation

The reported run used Python 3.12.10. The commands below show Windows PowerShell first; activate the environment before running the dataset, training, or evaluation commands.

```powershell
py -3.12 -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pip install --no-deps git+https://github.com/elastic/ember.git@d97a0b523de02f3fe5ea6089d080abacab6ee931
```

EMBER is needed only for initial vectorization. The pinned commit is the version used for this run.

Note: EMBER2018's original feature-extraction code expects older scikit-learn handling of a single string feature. `scripts/download_data.py` applies a small compatibility wrapper for this call, including in Windows worker processes. EMBER also reports that its features were originally computed with LIEF 0.9.0; the installed LIEF version can cause slight feature differences. If EMBER cannot be imported because of LIEF/Python compatibility, run only the data-preparation step in a compatible environment or the Docker image from the EMBER repository; training and evaluation do not otherwise need the `ember` package.

## Dataset Setup

* **Source:** [EMBER2018](https://github.com/elastic/ember) (Anderson & Roth, 2018), `ember_dataset_2018_2.tar.bz2`.
* The script downloads it, checks the SHA-256, extracts it and creates the vectorized files and `metadata.csv` (plan for 20+ GB of free disk and substantial time). If vectorization is interrupted, rerun the same command: incomplete output is regenerated; after a complete run, a marker lets the script skip vectorization on later runs.

```bash
python scripts/download_data.py
```

## Usage and Reproducing the Results

Seed 42. Training took about 8 minutes (480.7 seconds) on the machine used for this run. The CPU and RAM model were not recorded, so the timing is specific to this run and is not directly comparable with other hardware. The reported per-sample inference value is batch model-scoring time only.

```bash
python src/train.py --data-dir data/ember2018 --seed 42 --max-train 200000
python src/evaluate.py --data-dir data/ember2018 --models models
```

`evaluate.py` reads the seed and `--max-train` value saved by `train.py`, so both commands use exactly the same split. Pass `--max-train 0` to `train.py` only if sufficient RAM is available; evaluation then inherits that value from the saved configuration.

`train.py` writes the models and thresholds to `models/`, and `evaluate.py` writes the results table, figures and error lists to `results/`. Use `--max-train 0` to train on all data if you have the RAM (about 6 GB for the features alone).

## Use of AI Assistants and References

* **AI assistance:** an AI assistant helped review and debug the project code, improve the data-splitting and compatibility handling, and draft portions of this README's results discussion. The author ran the experiments and is responsible for verifying the analysis and the final submitted text.
* **References and software:** H. S. Anderson and P. Roth, [*EMBER: An Open Dataset for Training Static PE Malware Machine Learning Models*](https://arxiv.org/abs/1804.04637), 2018; E. Raff et al., [*Malware Detection by Eating a Whole EXE*](https://arxiv.org/abs/1710.09435), 2017; M. Sebastián, R. Rivera, P. Kotzias, and J. Caballero, [*AVCLASS: A Tool for Massive Malware Labeling*](https://software.imdea.org/~juanca/papers/avclass_raid16.pdf), RAID 2016; [EMBER source and dataset](https://github.com/elastic/ember); [LightGBM](https://lightgbm.readthedocs.io/) 4.7.0; [scikit-learn](https://scikit-learn.org/) 1.9.1; [pandas](https://pandas.pydata.org/) 3.0.6; [NumPy](https://numpy.org/) 2.5.3; [matplotlib](https://matplotlib.org/) 3.11.2; [joblib](https://joblib.readthedocs.io/) 1.6.0; and [LIEF](https://lief-project.github.io/) 0.17.6. AVClass family labels are noisy metadata, not ground-truth family identities. The installed EMBER package reports version 0.1.0; its exact Git commit is recorded in the installation command above.

## License

MIT License, see [LICENSE](LICENSE).
