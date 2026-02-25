import requests
import time
import logging
from datetime import datetime
from .database import get_connection

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# NVD suggests 6 seconds between requests without an API key
DEFAULT_DELAY = 6 

def extract_score(metrics):
    if not metrics:
        return None
    if "cvssMetricV31" in metrics:
        return metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
    if "cvssMetricV30" in metrics:
        return metrics["cvssMetricV30"][0]["cvssData"]["baseScore"]
    if "cvssMetricV2" in metrics:
        return metrics["cvssMetricV2"][0]["cvssData"]["baseScore"]
    return None


def fetch_and_store(api_key=None, batch_size=None):
    conn = get_connection()
    cursor = conn.cursor()

    # Resumption logic: start from current count
    current_count = cursor.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
    start_index = current_count
    results_per_page = 2000
    
    delay = 1 if api_key else DEFAULT_DELAY
    headers = {"apiKey": api_key} if api_key else {}

    fetched_this_session = 0
    logger.info(f"Initial Database Size: {current_count} records.")
    if batch_size:
        logger.info(f"Target Batch Size: {batch_size} records.")
    
    logger.info(f"Starting fetch from index {start_index}...")

    try:
        while True:
            params = {
                "startIndex": start_index,
                "resultsPerPage": results_per_page
            }

            try:
                response = requests.get(BASE_URL, params=params, headers=headers, timeout=30)
                response.raise_for_status()
                data = response.json()
            except Exception as e:
                logger.error(f"Error fetching data at index {start_index}: {e}")
                # Wait a bit longer on error
                time.sleep(delay * 2)
                continue

            vulnerabilities = data.get("vulnerabilities", [])
            total_results = data.get("totalResults", 0)
            
            if not vulnerabilities:
                logger.info("No more vulnerabilities found at API source.")
                break

            for item in vulnerabilities:
                cve = item.get("cve", {})
                if not cve: continue

                cve_id = cve.get("id")
                descriptions = cve.get("descriptions", [])
                description = descriptions[0]["value"] if descriptions else "No description available"
                status = cve.get("vulnStatus", "Unknown")
                identifier = cve.get("sourceIdentifier", "Unknown")

                published = cve.get("published")
                modified = cve.get("lastModified")

                score = extract_score(cve.get("metrics", {}))

                cursor.execute("""
                    INSERT OR IGNORE INTO cves
                    (cve_id, identifier, description, published_date,
                     last_modified_date, base_score, status)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    cve_id,
                    identifier,
                    description,
                    published,
                    modified,
                    score,
                    status
                ))

            conn.commit()
            num_new = len(vulnerabilities)
            start_index += num_new
            fetched_this_session += num_new
            
            total_stored = cursor.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
            logger.info(f"Current Database Size: {total_stored} records. [Fetched {fetched_this_session} items this session]")

            if batch_size and fetched_this_session >= batch_size:
                logger.info(f"Reached specified batch size of {batch_size}. Stopping session.")
                break

            if start_index >= total_results:
                logger.info(f"All available data ({total_results} records) has been fetched.")
                break

            # Rate limiting
            time.sleep(delay)

    finally:
        final_count = cursor.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
        logger.info(f"Session Finished. Final Database Size: {final_count} records.")
        conn.close()


