import pytest
from unittest.mock import patch
from detector import PhishingDetector

# --- FIXTURE ---
@pytest.fixture
def detector():
    return PhishingDetector()

# --- TEST 1: Heuristics ---
def test_heuristic_trigger(detector):
    """Test that rules work when AI returns 0."""
    with patch('detector.PhishingDetector.get_ai_score') as mock_ai:
        mock_ai.return_value = 0  # Force AI to be silent
        
        # Input has "urgent" (+20) and "bit.ly" (+30) -> Rules = 50
        # Math: (50 + 0) / 2 = 25
        result = detector.analyze(
            "URGENT: Click here http://bit.ly/test", 
            "bob@gmail.com", 
            ["http://bit.ly/test"]
        )
        
        assert result['confidence_score'] == 25
        assert result['classification'] == "Suspicious"

# --- TEST 2: AI Trigger ---
def test_ai_trigger(detector):
    """Test that AI works when rules return 0."""
    with patch('detector.PhishingDetector.get_ai_score') as mock_ai:
        mock_ai.return_value = 100  # Force AI to scream "Phishing"
        
        # Input is totally clean -> Rules = 0
        # Math: (0 + 100) / 2 = 50
        result = detector.analyze("Hello friend", "friend@gmail.com", [])
        
        assert result['confidence_score'] == 50
        assert result['classification'] == "Phishing"

# --- TEST 3: Impersonation ---
def test_impersonation(detector):
    """Test specific rule for support@gmail.com."""
    with patch('detector.PhishingDetector.get_ai_score') as mock_ai:
        mock_ai.return_value = 0
        
        result = detector.analyze("Hi", "support@gmail.com", [])
        
        # Rule (+40) / 2 = 20
        assert result['confidence_score'] == 20
        assert result['classification'] == "Suspicious"