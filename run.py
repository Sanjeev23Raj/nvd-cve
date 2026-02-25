import uvicorn
import os

if __name__ == "__main__":
    print("Starting NVD CVE Dashboard...")
    print("Access the dashboard at http://127.0.0.1:8000/cves/list")
    print("Access the API at http://127.0.0.1:8000/api/cves")
    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=True)
