
from analyzer import analyze_log

def test_normal_log():
    result = analyze_log("User logged in successfully")
    assert result["threat"] == False

def test_sql_injection():
    result = analyze_log("SELECT * FROM users WHERE id='1' OR '1'='1'")
    assert result["threat"] == True
