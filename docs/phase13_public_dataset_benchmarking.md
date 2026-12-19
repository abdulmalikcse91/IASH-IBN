# Phase 13: Public Dataset Benchmarking

## Goal

Phase 13 adds public dataset benchmarking for comparison only. The main contribution of the project remains the self-generated IBN-SDN security dataset.

## Dataset decision

| Dataset | Role | Priority | First paper usage |
|---|---|---:|---:|
| Self-generated IBN-SDN dataset | Main dataset and primary contribution | Highest | Yes |
| CICDDoS2019 | Public DDoS benchmark | High | Yes |
| CICIDS2017 | Secondary public IDS benchmark | High | Yes |
| Edge-IIoTset | Edge/IoT discussion only | Optional | No |

## Official sources

### CICDDoS2019

Official source: Canadian Institute for Cybersecurity, University of New Brunswick  
Dataset page: https://www.unb.ca/cic/datasets/ddos-2019.html

Use in this project:
- DDoS benchmark comparison
- External validation against a known public DDoS dataset
- Paper comparison only, not the main contribution

### CICIDS2017

Official source: Canadian Institute for Cybersecurity, University of New Brunswick  
Dataset page: https://www.unb.ca/cic/datasets/ids-2017.html

Use in this project:
- Secondary IDS benchmark comparison
- General intrusion detection reference
- Broader IDS discussion in the paper

## Colab-based ML workflow

The heavy ML benchmarking will be performed in Google Colab.

Workflow:

1. Download CSV ZIP files from official CIC sources.
2. Upload the ZIP files to Google Drive.
3. Mount Google Drive in Google Colab.
4. Extract the CSV files in Colab.
5. Clean labels and feature columns.
6. Train benchmark ML models.
7. Generate result tables and figures.
8. Export only final result summaries and figures back to this GitHub repository.

## GitHub storage rule

Do not commit raw public datasets, ZIP files, PCAP files, or extracted large CSV files.

Commit only:
- benchmark scripts
- documentation
- small summary CSV files
- final result figures
- final benchmark tables

## First paper positioning

The first journal paper will present the self-generated IBN-SDN dataset as the main dataset. CICDDoS2019 and CICIDS2017 will be used only for external comparison and credibility.
