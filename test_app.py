import pytest
from app import app
from unittest.mock import patch

@pytest.fixture
def client():
    # Configure Flask for testing mode
    app.config['TESTING'] = True
    with app.test_client() as client:
        yield client

def test_scan_endpoint_success(client):
    """Test that the /scan endpoint accepts JSON and returns JSON."""
    
    # Mock the detector so we don't actually call Google AI during API tests
    with patch('detector.PhishingDetector.analyze') as mock_analyze:
        # Define what the 'fake' detector returns
        mock_analyze.return_value = {
            "classification": "Safe",
            "confidence_score": 10,
            "reasons": []
        }

        # Send a fake POST request
        payload = {
            "body": "Test email",
            "sender": "test@example.com",
            "links": []
        }
        response = client.post('/scan', json=payload)

        # Assertions
        assert response.status_code == 200
        assert response.json['classification'] == "Safe"

def test_scan_endpoint_missing_data(client):
    """Test that the endpoint handles missing fields gracefully."""
    with patch('detector.PhishingDetector.analyze') as mock_analyze:
        mock_analyze.return_value = {"classification": "Safe"}
        
        # Send empty JSON
        response = client.post('/scan', json={})
        
        assert response.status_code == 200
        # Should not crash 500