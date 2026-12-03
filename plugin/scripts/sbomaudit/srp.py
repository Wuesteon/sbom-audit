"""ENISA Single Reporting Platform (SRP): the CRA Art. 14 report fields and the CSIRTs designated as coordinators.

Data only. Sources (shipped, never fetched; sbom-audit makes no call to ENISA):
- CRA SRP Glossary, version 1.7, last update 27 November 2026: field numbers, names, length limits and what each
  stage (early warning 24 h, notification 72 h, final report) requires.
  https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp/cra-srp-glossary2
- List of CSIRTs designated as coordinators, last updated 10 September 2026 (contact URLs only; ENISA names no
  organisation on that page, so neither does this table).
  https://www.enisa.europa.eu/topics/product-security/vulnerability-services/eu-incident-response-and-cyber-crisis-management/single-reporting-platform-srp/list-of-csirts-designated-as-coordinators
- SRP FAQ (updated 17 November 2026): no API (FAQ 15), English only (FAQ 24), the platform's 72 h counter starts
  48 h after the early-warning submission (FAQ 26).
"""
from __future__ import annotations

from dataclasses import dataclass

GLOSSARY = "ENISA CRA SRP Glossary v1.7 (27 Nov 2026)"
CSIRT_LIST = "ENISA list of CSIRTs designated as coordinators (10 Sep 2026)"
FAQ_COUNTER = ("ENISA SRP FAQ 26: the platform sets its 72 h counter 48 h after the early-warning submission, "
               "so it can show the notification as due before 72 h have passed since awareness")

STAGES = ("early_warning", "notification", "final_report")
STAGE_TITLES = {"early_warning": "Early warning (24 h)", "notification": "Notification (72 h)",
                "final_report": "Final report"}

# per-stage requirement: R required (M in the glossary: mandatory), O optional, - not asked at that stage
R, O, N = "required", "optional", "-"


@dataclass(frozen=True)
class Field:
    nr: str              # the glossary's number: "2", "v21", "i37"
    name: str
    limit: int | None    # maximum characters, None when the glossary gives none
    stages: tuple        # requirement at (early_warning, notification, final_report)
    applies: str         # "both" | "vulnerability" | "incident"
    source: str          # case | config | fact | answer | system
    hint: str = ""

    def need(self, stage: str) -> str:
        return self.stages[STAGES.index(stage)]


FIELDS: tuple[Field, ...] = (
    Field("1", "Notification type", None, (R, N, N), "both", "case", "Vulnerability or Incident"),
    Field("2", "Title", 255, (R, N, N), "both", "answer", "short human-readable name of the case"),
    Field("3", "Summary", 4000, (R, N, N), "both", "answer", "concise overview: facts, product, issue"),
    Field("4", "Manufacturer name", None, (R, N, N), "both", "system", "filled by the SRP from your registration"),
    Field("5", "Member States where the product is available", None, (R, N, N), "both", "config",
          "set member_states for the product in sbom-audit.toml"),
    Field("6", "Product name", 255, (R, N, N), "both", "config"),
    Field("7", "Product version", 255, (R, N, N), "both", "answer", "affected versions, releases or builds"),
    Field("7a", "Additional information", 255, (O, N, N), "both", "answer"),
    Field("8", "Product type", None, (O, N, N), "both", "config", "Default, Important or Critical"),
    Field("9", "Product class", None, (O, N, N), "both", "config", "Class I or Class II (important products)"),
    Field("10", "Product category", None, (O, N, N), "both", "config", "the Annex III or IV category"),
    Field("11", "End of the support indicator", None, (O, N, N), "both", "fact", "Yes or No"),
    Field("12", "Component name", 255, (O, N, N), "both", "fact", "affected component and version"),
    Field("13", "Mitigating measure expected shortly", None, (O, N, N), "both", "answer",
          "Yes, No or Already exists"),
    Field("14", "User action able to reduce impact", 4000, (O, N, N), "both", "answer"),
    Field("15", "Considered sensitivity of information", 255, (O, O, N), "both", "answer"),
    Field("16", "Corrective or mitigating measures taken", 2000, (O, O, R), "both", "answer"),
    Field("17", "Corrective or mitigating measures that users can take", 4000, (O, O, R), "both", "answer"),
    Field("18", "Attack vector", 255, (N, O, N), "both", "answer"),
    Field("v19", "CVE ID", None, (O, N, N), "vulnerability", "fact", "exactly as published; empty if none"),
    Field("v20", "EUVD ID", None, (O, N, N), "vulnerability", "answer", "exactly as published; empty if none"),
    Field("v21", "General information", 4000, (O, R, N), "vulnerability", "answer",
          "the vulnerability and how exploitation works"),
    Field("v22", "Date when corrective or mitigating measure has been available", None, (O, O, R),
          "vulnerability", "case", "record the step measure_available"),
    Field("v23", "Details about the security update/corrective measure available", 2000, (O, O, R),
          "vulnerability", "answer"),
    Field("v24", "Description of the severity of the vulnerability", 4000, (O, O, R), "vulnerability", "answer",
          "severity rating and rationale"),
    Field("v25", "Description of the impact of the vulnerability", 4000, (O, O, R), "vulnerability", "answer"),
    Field("v26", "Date and time when you become aware of the Actively Exploited Vulnerability", None, (R, N, N),
          "vulnerability", "case"),
    Field("v26a", "Date and time when the Actively Exploited Vulnerability occurred", None, (O, O, N),
          "vulnerability", "answer"),
    Field("v27", "Malicious actor that has exploited/is exploiting the vulnerability", 100, (O, O, O),
          "vulnerability", "answer", "required in the final report if such information is available"),
    Field("v28", "Particularly Exceptional Circumstances (PEC)", None, (N, O, N), "vulnerability", "answer"),
    Field("v29", "PEC delay reason", None, (N, O, N), "vulnerability", "answer"),
    Field("v30", "Further information", 800, (N, O, N), "vulnerability", "answer", "only under PEC"),
    Field("i31", "Incident is suspected of unlawful or malicious acts", 255, (R, O, N), "incident", "answer",
          "Yes, No or Unknown, with optional details"),
    Field("i32", "General information about the nature of the incident", 4000, (O, R, N), "incident", "answer"),
    Field("i33", "Applied and ongoing mitigation measures", 4000, (O, O, R), "incident", "answer"),
    Field("i34", "Detailed description of the severity of the incident", 4000, (O, O, R), "incident", "answer"),
    Field("i35", "Detailed description of the impact of the incident", 4000, (O, O, R), "incident", "answer"),
    Field("i36", "Type of threat or root cause that is likely to have triggered the incident", 255, (O, O, R),
          "incident", "answer", "mark it preliminary while the analysis is incomplete"),
    Field("i37", "Date and time when you become aware of the incident", None, (R, N, N), "incident", "case"),
    Field("i38", "Date and time when the incident occurred", None, (O, O, N), "incident", "answer"),
    Field("i39", "Initial assessment of the incident", 4000, (O, R, N), "incident", "answer",
          "preliminary severity, scope and likely impact"),
)

PRODUCT_TYPES = {"default": "Default", "important": "Important", "critical": "Critical"}
PRODUCT_CLASSES = {"I": "Class I", "II": "Class II"}

# ISO 3166-1 alpha-2 of the 27 Member States -> (name, [contact URLs as ENISA lists them])
CSIRTS: dict[str, tuple[str, tuple[str, ...]]] = {
    "AT": ("Austria", ("https://www.cert.at/en/about-us/contact/",)),
    "BE": ("Belgium", ("https://ccb.belgium.be/contacts",)),
    "BG": ("Bulgaria", ("https://www.govcert.bg/en/contact-us/",)),
    "HR": ("Croatia", ("https://ncsc.hr/hr/kontakt",)),
    "CY": ("Cyprus", ("https://www.csirt.cy/en/contact-us",)),
    "CZ": ("Czechia", ("https://nukib.gov.cz/cs/kontakty/",)),
    "DK": ("Denmark", ("https://www.fe-ddis.dk/da/arbejdsomrade-a/Cybertruslen/",)),
    "EE": ("Estonia", ("https://www.ria.ee/en/cyber-security/handling-cyber-incidents-cert-ee",)),
    "FI": ("Finland", ("https://www.kyberturvallisuuskeskus.fi/en/contact-us/contact",)),
    "FR": ("France", ("https://www.cert.ssi.gouv.fr/contact-us/",)),
    "DE": ("Germany", ("https://www.bsi.bund.de/EN/CERT-Bund/",)),
    "GR": ("Greece", ("https://cyber.gov.gr/el-csirt/",)),
    "HU": ("Hungary", ("https://ncsc.gov.hu",)),
    "IE": ("Ireland", ("https://www.ncsc.gov.ie/cra/",)),
    "IT": ("Italy", ("https://www.acn.gov.it/portale/csirt-italia/chi-siamo",)),
    "LV": ("Latvia", ("https://cert.lv/uploads/par-mums/RFC_2350_CERT-LV_21072025.pdf",)),
    "LT": ("Lithuania", ("https://www.nksc.lt/kontaktai.html",)),
    "LU": ("Luxembourg", ("https://www.circl.lu/pub/coordinated-vulnerability-disclosure/",)),
    "MT": ("Malta", ("https://www.mita.gov.mt",)),
    "NL": ("Netherlands", ("https://www.ncsc.nl/contact",)),
    "PL": ("Poland", ("https://cert.pl/en/cvd/",)),
    "PT": ("Portugal", ("https://www.cncs.gov.pt/pt/certpt/rfc-2350",)),
    "RO": ("Romania", ("https://www.dnsc.ro/contact",)),
    "SK": ("Slovakia", ("https://www.sk-cert.sk",)),
    "SI": ("Slovenia", ("https://www.cert.si/en/about-si-cert/",)),
    "ES": ("Spain", ("https://www.incibe.es/en/incibe-cert/early-warning/vulnerabilities/cve-assignment-publication",)),
    "SE": ("Sweden", ("https://cert.se/rapportera/",)),
}
ALIASES = {"EL": "GR"}        # the EU's own code for Greece


def member_state(code: str) -> str | None:
    """The ISO code of an EU Member State (`EL` accepted for Greece), None when `code` is not one."""
    c = ALIASES.get(code.strip().upper(), code.strip().upper())
    return c if c in CSIRTS else None


def fields_for(case_type: str) -> list[Field]:
    return [f for f in FIELDS if f.applies in ("both", case_type)]


def field(nr: str) -> Field:
    return next(f for f in FIELDS if f.nr == nr)
