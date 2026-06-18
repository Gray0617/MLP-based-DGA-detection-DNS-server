"""Wrapper to run the dashboard Flask app — ensures module is loaded as 'dashboard' not '__main__'."""
from dashboard import app

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5500, debug=False)
