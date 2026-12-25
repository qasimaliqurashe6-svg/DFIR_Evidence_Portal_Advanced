"""Local API smoke test. Run with the backend virtual environment activated."""
import os
import uuid
from pathlib import Path
from fastapi.testclient import TestClient
import main

client=TestClient(main.app)

# Regression: mmls rows contain a table-entry index before the sector columns.
mmls_sample="""Slot      Start        End          Length       Description
000:  Meta  0000000000   0000000000   0000000001   Primary Table (#0)
001:  ----- 0000000000   0000000062   0000000063   Unallocated
002:  000   0000000063   0004114403   0004114341   Win95 FAT32 (0x0b)
"""
assert main.parse_mmls(mmls_sample)==[{
    "slot":"002:","start_sector":63,"end_sector":4114403,
    "length_sectors":4114341,"description":"Win95 FAT32 (0x0b)"
}], "mmls partition start-sector parsing regression"
health=client.get("/api/health")
assert health.status_code==200 and health.json()["status"]=="ok"
password=os.getenv("DFIR_ADMIN_PASSWORD")
if not password:
    credentials=Path(main.DATA)/"INITIAL_ADMIN_CREDENTIALS.txt"
    if not credentials.exists():
        raise RuntimeError("Set DFIR_ADMIN_PASSWORD or read backend/data/INITIAL_ADMIN_CREDENTIALS.txt")
    password=credentials.read_text(encoding="utf-8").split("Password: ",1)[1].splitlines()[0]
login=client.post("/api/auth/login",json={"username":"admin","password":password})
assert login.status_code==200, login.text
headers={"Authorization":"Bearer "+login.json()["token"]}
case=client.post("/api/cases",headers=headers,json={"title":"Smoke test case","description":"Temporary API test","priority":"Low"})
assert case.status_code==200,case.text
cid=case.json()["id"]
upload=client.post("/api/evidence/upload",headers=headers,data={"case_id":cid,"description":"Temporary test evidence","source_url":"https://cfreds.nist.gov/","examiner_timezone":"Asia/Karachi"},files={"file":("smoke-test.dd",b"not-a-real-disk-image","application/octet-stream")})
assert upload.status_code==200,upload.text
eid=upload.json()["id"]
assert all(upload.json().get(k) for k in ("md5","sha1","sha256"))
assert upload.json()["working_copy_created"] is True
verify=client.post(f"/api/evidence/{eid}/verify",headers=headers)
assert verify.status_code==200 and verify.json()["match"] is True,verify.text
gt=client.post(f"/api/evidence/{eid}/ground-truth",headers=headers,json={"md5":upload.json()["md5"],"sha1":upload.json()["sha1"],"sha256":upload.json()["sha256"],"source_url":"https://cfreds.nist.gov/"})
assert gt.status_code==200 and gt.json()["all_match"] is True,gt.text
activity=client.post(f"/api/evidence/{eid}/activity",headers=headers,json={"action":"Smoke test activity","notes":"Automated API validation","examiner_timezone":"Asia/Karachi"})
assert activity.status_code==200,activity.text
chain=client.get(f"/api/custody/{eid}/verify",headers=headers)
assert chain.status_code==200 and chain.json()["valid"] is True,chain.text
report=client.get(f"/api/reports/{cid}.pdf",headers=headers)
assert report.status_code==200 and report.content.startswith(b"%PDF"),"PDF report generation failed"
readonly_username="readonly_"+uuid.uuid4().hex[:8]
readonly_password="ReadOnly-Test-Password-"+uuid.uuid4().hex[:8]
user=client.post("/api/users",headers=headers,json={"username":readonly_username,"password":readonly_password,"role":"Read-Only Auditor"})
assert user.status_code==200,user.text
ro=client.post("/api/auth/login",json={"username":readonly_username,"password":readonly_password})
assert ro.status_code==200,ro.text
ro_headers={"Authorization":"Bearer "+ro.json()["token"]}
denied=client.post("/api/cases",headers=ro_headers,json={"title":"Should be denied","description":"","priority":"Low"})
assert denied.status_code==403,"Read-only role was not blocked from creating a case"
print("API smoke test passed: health, login, case creation, master/working evidence upload, MD5/SHA-1/SHA-256, integrity verification, ground-truth comparison, activity/custody validation, PDF report, user creation, and role enforcement.")
print("The smoke-test file is arbitrary test bytes, not a valid forensic image.")
