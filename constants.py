# =====================================
# Risk Thresholds
# =====================================

CRITICAL_THRESHOLD = 80

HIGH_THRESHOLD = 60

MEDIUM_THRESHOLD = 40



# =====================================
# Risk Scores
# =====================================

AFTER_HOURS_SCORE = 20

PERSONAL_DEVICE_SCORE = 15

VPN_SCORE = 15

HIGH_VOLUME_ACCESS_SCORE = 25

CRITICAL_FILE_SCORE = 15

ML_ANOMALY_SCORE = 30



# =====================================
# Severity Labels
# =====================================

CRITICAL = "CRITICAL"

HIGH = "HIGH"

MEDIUM = "MEDIUM"

LOW = "LOW"



# =====================================
# Scanner Risk Labels
# Backward compatibility
# =====================================

CRITICAL_RISK = CRITICAL

HIGH_RISK = HIGH

MEDIUM_RISK = MEDIUM

LOW_RISK = LOW



# =====================================
# Scanner Risk Weights
# =====================================

RISK_WEIGHTS = {
    "LOW": 5,
    "MEDIUM": 15,
    "HIGH": 35,
    "CRITICAL": 60,
}


# =====================================
# Secret Detection
# =====================================

# Minimum length of a string before entropy analysis

MIN_SECRET_LENGTH = 20


# Minimum Shannon entropy score

MIN_SECRET_ENTROPY = 3.8


# Finding label

HIGH_ENTROPY_SECRET = "HIGH_ENTROPY_SECRET"


# =====================================
# Organizational Security Score
# =====================================
# NOTE: These weights, penalty caps, and posture thresholds are the project
# author's own heuristic choices — not an industry-standard benchmark.
# The alerts/day saturation limit assumes an organization of roughly this
# demo dataset's size (~100 employees / ~200 access events per day).

SECURITY_SCORE_BASE = 100
SECURITY_SCORE_STRONG_THRESHOLD = 80
SECURITY_SCORE_MODERATE_THRESHOLD = 50
SECURITY_SCORE_INSUFFICIENT_DATA_LABEL = "Insufficient data"

SECURITY_SCORE_CRITICAL_BASE_PENALTY = 15
SECURITY_SCORE_CRITICAL_PER_FILE_PENALTY = 10
SECURITY_SCORE_CRITICAL_MAX_PENALTY = 40

SECURITY_SCORE_HIGH_RISK_MAX_PENALTY = 30

SECURITY_SCORE_ANOMALY_MAX_PENALTY = 30
SECURITY_SCORE_ANOMALY_WINDOW_DAYS = 7
SECURITY_SCORE_ANOMALY_FULL_PENALTY_PER_DAY = 5.0
