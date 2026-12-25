import os,re,uuid,hmac,hashlib,secrets,shutil,subprocess,time,tempfile,json,sqlite3
from pathlib import Path
from contextlib import contextmanager
from datetime import datetime,timezone
from typing import Optional
from fastapi import FastAPI,UploadFile,File,Form,HTTPException,Depends,Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel,Field
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle,Image as RLImage
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet,ParagraphStyle
from reportlab.lib.units import mm
from xml.sax.saxutils import escape as xml_escape

BASE=Path(__file__).resolve().parent; DATA=BASE/"data"; EVIDENCE=DATA/"evidence"; SHOTS=DATA/"screenshots"; WORKING=DATA/"working"; IMPORTS=DATA/"imports"
DB=DATA/"dfir.sqlite3"; MAX_UPLOAD=int(os.getenv("DFIR_MAX_UPLOAD_BYTES",str(20*1024**3)))
TOKEN_SECRET_CONFIGURED=bool(os.getenv("DFIR_TOKEN_SECRET"))
SECRET=(os.getenv("DFIR_TOKEN_SECRET") or secrets.token_hex(32)).encode()
for p in (DATA,EVIDENCE,SHOTS,WORKING,IMPORTS): p.mkdir(parents=True,exist_ok=True)
app=FastAPI(title="DFIR Evidence Portal API",version="3.0.0")
app.add_middleware(CORSMiddleware,allow_origins=["http://localhost:5173","http://127.0.0.1:5173"],allow_methods=["*"],allow_headers=["*"])

def now(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def esc(v): return xml_escape(str(v if v is not None else ""))
@contextmanager
def conn():
    c=sqlite3.connect(DB)
    c.row_factory=sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    try:
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()
def pw_hash(pw,salt=None):
    salt=salt or secrets.token_bytes(16)
    return salt.hex()+"$"+hashlib.pbkdf2_hmac("sha256",pw.encode(),salt,240000).hex()
def pw_ok(pw,stored):
    try:
        s,h=stored.split("$"); return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256",pw.encode(),bytes.fromhex(s),240000).hex(),h)
    except Exception: return False
def init():
    with conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,username TEXT UNIQUE,password_hash TEXT,role TEXT,created_at TEXT);
        CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY,case_number TEXT UNIQUE,title TEXT,description TEXT,status TEXT,priority TEXT,created_by TEXT,created_at TEXT,updated_at TEXT);
        CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY,case_id TEXT REFERENCES cases(id),filename TEXT,stored_name TEXT,description TEXT,size_bytes INTEGER,sha256 TEXT,acquired_at TEXT,acquired_by TEXT,status TEXT,analysis_json TEXT);
        CREATE TABLE IF NOT EXISTS findings(id TEXT PRIMARY KEY,case_id TEXT REFERENCES cases(id),evidence_id TEXT,title TEXT,severity TEXT,category TEXT,description TEXT,source_reference TEXT,created_by TEXT,created_at TEXT);
        CREATE TABLE IF NOT EXISTS custody(id TEXT PRIMARY KEY,case_id TEXT,evidence_id TEXT,action TEXT,person TEXT,notes TEXT,event_time TEXT,previous_hash TEXT,record_hash TEXT);
        CREATE TABLE IF NOT EXISTS audit(id TEXT PRIMARY KEY,username TEXT,action TEXT,target TEXT,details TEXT,event_time TEXT);
        CREATE TABLE IF NOT EXISTS screenshots(id TEXT PRIMARY KEY,case_id TEXT,filename TEXT,stored_name TEXT,caption TEXT,created_at TEXT,created_by TEXT);
        CREATE TABLE IF NOT EXISTS forensic_artifacts(id TEXT PRIMARY KEY,case_id TEXT,evidence_id TEXT,artifact_type TEXT,filename TEXT,stored_name TEXT,sha256 TEXT,parsed_json TEXT,created_at TEXT,created_by TEXT);
        CREATE TABLE IF NOT EXISTS examination_imports(id TEXT PRIMARY KEY,case_id TEXT,evidence_id TEXT,tool_name TEXT,report_type TEXT,source_reference TEXT,filename TEXT,stored_name TEXT,sha256 TEXT,notes TEXT,created_at TEXT,created_by TEXT);
        """)
        # Forward-compatible schema migrations for earlier portal databases.
        migrations={
          "evidence": {"md5":"TEXT", "sha1":"TEXT", "source_url":"TEXT", "classification":"TEXT", "expected_hashes_json":"TEXT", "examiner_timezone":"TEXT", "acquisition_details":"TEXT", "working_stored_name":"TEXT"},
          "cases": {"scenario":"TEXT", "source_url":"TEXT", "case_reference":"TEXT", "examiner_timezone":"TEXT"}
        }
        for table, cols in migrations.items():
            existing={r[1] for r in c.execute(f"PRAGMA table_info({table})").fetchall()}
            for col, typ in cols.items():
                if col not in existing: c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")
        if not c.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            initial_password=os.getenv("DFIR_ADMIN_PASSWORD")
            if not initial_password:
                initial_password=secrets.token_urlsafe(18)
                credentials=DATA/"INITIAL_ADMIN_CREDENTIALS.txt"
                credentials.write_text("DFIR Evidence Portal initial administrator\nUsername: admin\nPassword: "+initial_password+"\nChange this password after first sign-in.\n",encoding="utf-8")
                try: os.chmod(credentials,0o600)
                except OSError: pass
            c.execute("INSERT INTO users VALUES(?,?,?,?,?)",("admin-id","admin",pw_hash(initial_password),"Administrator",now()))
        if not c.execute("SELECT 1 FROM cases LIMIT 1").fetchone():
            c.execute("INSERT INTO cases(id,case_number,title,description,status,priority,created_by,created_at,updated_at,scenario,source_url,examiner_timezone) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",("sample-case","DFIR-DL-01","Data Leakage — NIST CFReDS Investigation","Academic investigation scenario for examining possible unauthorized disclosure of sensitive information. Replace this demonstration case with the exact CFReDS case and record the official source details.","Open","Medium","admin",now(),now(),"Data Leakage","https://cfreds.nist.gov/","Asia/Karachi"))
init()
def audit(user,action,target="",details=""):
    with conn() as c: c.execute("INSERT INTO audit VALUES(?,?,?,?,?,?)",(str(uuid.uuid4()),user,action,target,details,now()))
def tool(name):
    custom=os.getenv("DFIR_"+name.upper()+"_PATH")
    return custom if custom and Path(custom).exists() else shutil.which(name)
def run(args,timeout=300):
    try:
        p=subprocess.run(args,capture_output=True,text=True,timeout=timeout,shell=False,errors="replace")
        return {"available":True,"returncode":p.returncode,"stdout":p.stdout[-500000:],"stderr":p.stderr[-50000:],"command":args}
    except FileNotFoundError: return {"available":False,"returncode":None,"stdout":"","stderr":f"{args[0]} not found on PATH","command":args}
    except subprocess.TimeoutExpired: return {"available":True,"returncode":-1,"stdout":"","stderr":f"Timed out after {timeout}s","command":args}
def sha(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for b in iter(lambda:f.read(4*1024*1024),b""): h.update(b)
    return h.hexdigest()
def hash_file_all(path):
    hashes={"md5":hashlib.md5(usedforsecurity=False),"sha1":hashlib.sha1(usedforsecurity=False),"sha256":hashlib.sha256()}
    with open(path,"rb") as f:
        for chunk in iter(lambda:f.read(4*1024*1024),b""):
            for h in hashes.values(): h.update(chunk)
    return {name:h.hexdigest() for name,h in hashes.items()}

def token(username,role):
    exp=int(time.time())+43200; payload=f"{username}|{role}|{exp}"
    return payload+"|"+hmac.new(SECRET,payload.encode(),hashlib.sha256).hexdigest()
def user_dep(authorization:Optional[str]=Header(default=None)):
    try:
        raw=authorization.removeprefix("Bearer "); u,r,e,s=raw.split("|",3); payload=f"{u}|{r}|{e}"
        if not hmac.compare_digest(s,hmac.new(SECRET,payload.encode(),hashlib.sha256).hexdigest()) or int(e)<time.time(): raise ValueError()
        with conn() as c: row=c.execute("SELECT role FROM users WHERE username=?",(u,)).fetchone()
        if not row or row["role"]!=r: raise ValueError()
        return {"username":u,"role":r}
    except Exception: raise HTTPException(401,"Sign in again; session invalid or expired.")
def role_dep(*roles):
    def check(u=Depends(user_dep)):
        if u["role"] not in roles: raise HTTPException(403,"Insufficient role permissions.")
        return u
    return check
def evidence_row(eid,require_working=False):
    with conn() as c: row=c.execute("SELECT * FROM evidence WHERE id=?",(eid,)).fetchone()
    if not row: raise HTTPException(404,"Evidence not found.")
    master=EVIDENCE/row["stored_name"]
    if not master.exists(): raise HTTPException(404,"Stored master evidence file is missing.")
    working=WORKING/row["working_stored_name"] if row["working_stored_name"] else None

    # Legacy versions used `<id>.working` for every image. That hides the
    # original extension from format-aware tools (libewf/Sleuth Kit require
    # E01-style names for EWF). Rename only the working copy, never the
    # preserved master. Renaming does not alter bytes or acquisition hashes.
    if working and working.is_file() and working.suffix.lower()==".working":
        source_suffix=Path(row["filename"] or "").suffix or ".img"
        compatible_name=f"{eid}{source_suffix}"
        compatible_path=WORKING/compatible_name
        if compatible_path.exists():
            if not hmac.compare_digest(sha(working),sha(compatible_path)):
                raise HTTPException(409,"A format-preserving working-copy filename already exists with different contents. Manual review is required.")
            working.unlink()
        else:
            os.replace(working,compatible_path)
        with conn() as c:
            c.execute("UPDATE evidence SET working_stored_name=? WHERE id=?",(compatible_name,eid))
        row=dict(row)
        row["working_stored_name"]=compatible_name
        working=compatible_path

    if require_working and (not working or not working.is_file()):
        raise HTTPException(409,"Verified working copy is missing. Restore it from the preserved master, verify its hashes, then retry. The master will not be used for analysis.")
    p=working if working and working.is_file() else master
    return row,p
def custody(case_id,eid,action,person,notes=""):
    # Serialize read-next-hash + insert so concurrent examiner actions cannot fork the chain.
    with conn() as c:
        c.execute("BEGIN IMMEDIATE")
        prev=c.execute("SELECT record_hash FROM custody WHERE evidence_id=? ORDER BY event_time DESC, rowid DESC LIMIT 1",(eid,)).fetchone()
        prevhash=prev["record_hash"] if prev else None
        ts=now()
        digest=hashlib.sha256("|".join([case_id,eid,action,person,notes,ts,prevhash or ""]).encode()).hexdigest()
        c.execute("INSERT INTO custody VALUES(?,?,?,?,?,?,?,?,?)",(str(uuid.uuid4()),case_id,eid,action,person,notes,ts,prevhash,digest))
    return digest


def parse_bodyfile(bodyfile):
    events=[]
    for line in (bodyfile or "").splitlines():
        parts=line.split("|")
        if len(parts)<11: continue
        try:
            name=parts[1]; inode=parts[2]; size=parts[6]
            stamps=[]
            for label,index in [("access",7),("modify",8),("change",9),("birth",10)]:
                try:
                    epoch=int(parts[index])
                    if epoch>0: stamps.append({"kind":label,"epoch":epoch,"time":datetime.fromtimestamp(epoch,timezone.utc).isoformat(timespec="seconds")})
                except Exception: pass
            for stamp in stamps:
                events.append({"path":name,"inode":inode,"size":size,"event":stamp["kind"],"timestamp":stamp["time"],"epoch":stamp["epoch"]})
        except Exception: continue
    events.sort(key=lambda x:x["epoch"])
    return events[-2000:]


def parse_mmls(text):
    """Parse Sleuth Kit mmls rows without treating the table-entry index as a sector.

    Standard rows look like: ``002: 000 0000000063 0004114403 0004114341 Win95 FAT32``.
    The second column (``000``) is a table-entry index, not the start sector.
    Some older/alternate output omits that column, so support both layouts.
    """
    parts=[]
    for line in (text or "").splitlines():
        tokens=line.split()
        if len(tokens)<4 or not tokens[0].endswith(":"):
            continue

        # mmls normally includes a table-entry column (Meta, -----, or a
        # short numeric index) between the slot and the three sector values.
        second=tokens[1]
        has_entry_column=(second in ("Meta", "-----", "-------") or
                          bool(re.fullmatch(r"\d{1,4}:\d{1,4}",second)) or
                          (second.isdigit() and len(second)<=4 and len(tokens)>=5))
        first_sector=2 if has_entry_column else 1
        sector_tokens=tokens[first_sector:first_sector+3]
        if len(sector_tokens)!=3 or not all(value.isdigit() for value in sector_tokens):
            continue
        start,end,length=map(int,sector_tokens)
        desc=" ".join(tokens[first_sector+3:]).strip()
        if not desc or "unallocated" in desc.lower() or "primary table" in desc.lower() or desc.lower()=="meta":
            continue
        # Ignore malformed rows rather than trusting inconsistent sector math.
        if end < start or length != end-start+1:
            continue
        parts.append({"slot":tokens[0],"start_sector":start,"end_sector":end,
                      "length_sectors":length,"description":desc})
    return parts

def triage_from_listing(listing,deleted):
    indicators=[]
    extensions={".ps1":"PowerShell script",".bat":"Batch script",".cmd":"Command script",".vbs":"VBScript",".js":"JavaScript file",".hta":"HTML application",".exe":"Executable",".dll":"Dynamic library",".scr":"Screen saver executable",".zip":"Archive",".7z":"Archive",".rar":"Archive"}
    seen=set()
    for line in (listing or "").splitlines():
        candidate=line.split(":",1)[-1].strip() if ":" in line else line.strip()
        ext=Path(candidate.replace("\\\\","/")).suffix.lower()
        if ext in extensions and candidate not in seen:
            seen.add(candidate)
            indicators.append({"type":"file_extension","path":candidate,"detail":f"File extension associated with {extensions[ext]}; validate its contents and context."})
        base=Path(candidate.replace("\\\\","/")).name.lower()
        if base.startswith(".") and base not in (".","..") and candidate not in seen:
            seen.add(candidate); indicators.append({"type":"dotfile","path":candidate,"detail":"Dot-prefixed filename; confirm whether it is hidden or simply named this way."})
    deleted_lines=(deleted or "").splitlines()
    if deleted_lines:
        indicators.append({"type":"deleted_entries","count":len(deleted_lines),"detail":"Deleted-entry records were returned by the file-system listing tool; validate each entry and recover only where appropriate."})
    suspicious_ext=set(extensions)
    for line in deleted_lines:
        candidate=line.split(":",1)[-1].strip() if ":" in line else line.strip()
        ext=Path(candidate.replace("\\\\","/")).suffix.lower()
        if ext in suspicious_ext:
            indicators.append({"type":"deleted_suspicious_file_candidate","path":candidate,"detail":f"Deleted entry has a {extensions[ext]}-associated extension. Recover and inspect before drawing conclusions."})
    for line in (listing or "").splitlines():
        candidate=line.split(":",1)[-1].strip() if ":" in line else line.strip()
        name=Path(candidate.replace("\\\\","/")).name.lower()
        if re.search(r"\.(pdf|docx|xlsx|jpg|png)\.(exe|scr|js|hta)$",name):
            indicators.append({"type":"double_extension_candidate","path":candidate,"detail":"Filename has a document/image extension followed by an executable/script extension; validate the file signature and contents."})
    return indicators[:500]

class Login(BaseModel): username:str; password:str
class UserCreate(BaseModel):
    username:str=Field(min_length=3,max_length=50)
    password:str=Field(min_length=10,max_length=200)
    role:str="Security Analyst"
class CaseCreate(BaseModel): title:str=Field(min_length=2,max_length=180); description:str=""; priority:str="Medium"
class Finding(BaseModel):
    case_id:str; evidence_id:Optional[str]=None; title:str; severity:str="Medium"; category:str="Other"; description:str; source_reference:str=""
class Recover(BaseModel): inode:str; partition_offset:Optional[int]=None
class YaraScan(BaseModel): rules_text:str=""; max_scan_mb:int=512
class Custody(BaseModel): evidence_id:str; action:str; notes:str=""; examiner_timezone:str="UTC"
class GroundTruth(BaseModel):
    md5:Optional[str]=None; sha1:Optional[str]=None; sha256:Optional[str]=None
    source_url:str=""; source_label:str="NIST CFReDS ground truth"
class CaseContext(BaseModel):
    scenario:str="Data Leakage"; source_url:str=""; case_reference:str=""; examiner_timezone:str="UTC"
class ActivityRecord(BaseModel): action:str; notes:str=""; examiner_timezone:str="UTC"
class ExaminationNote(BaseModel): tool_name:str; report_type:str="Other"; source_reference:str=""; notes:str=""

@app.get("/api/health")
def health(): return {"status":"ok","version":"3.0.0","tools":{n:bool(tool(n)) for n in ["mmls","fsstat","fls","icat","exiftool","yara"]},"max_upload_bytes":MAX_UPLOAD,"hash_algorithms":["MD5","SHA-1","SHA-256"],"browser_artifact_import":True,"communication_artifact_import":True,"external_examination_import":True,"token_secret_configured":TOKEN_SECRET_CONFIGURED}
@app.post("/api/auth/login")
def login(b:Login):
    with conn() as c: r=c.execute("SELECT * FROM users WHERE username=?",(b.username,)).fetchone()
    if not r or not pw_ok(b.password,r["password_hash"]):
        audit(b.username,"LOGIN_FAILED","auth"); raise HTTPException(401,"Incorrect username or password.")
    audit(b.username,"LOGIN_SUCCESS","auth")
    return {"token":token(r["username"],r["role"]),"username":r["username"],"role":r["role"]}
@app.get("/api/auth/me")
def me(u=Depends(user_dep)): return u
@app.get("/api/dashboard")
def dashboard(u=Depends(user_dep)):
    with conn() as c:
        q=lambda sql:c.execute(sql).fetchone()[0]
        recent=c.execute("SELECT * FROM audit ORDER BY event_time DESC LIMIT 8").fetchall()
        return {"cases":q("SELECT COUNT(*) FROM cases"),"evidence":q("SELECT COUNT(*) FROM evidence"),"findings":q("SELECT COUNT(*) FROM findings"),"high_findings":q("SELECT COUNT(*) FROM findings WHERE severity IN ('High','Critical')"),"recent":[dict(x) for x in recent]}
@app.get("/api/cases")
def cases(u=Depends(user_dep)):
    with conn() as c: return [dict(x) for x in c.execute("SELECT c.*,(SELECT COUNT(*) FROM evidence e WHERE e.case_id=c.id) evidence_count,(SELECT COUNT(*) FROM findings f WHERE f.case_id=c.id) finding_count FROM cases c ORDER BY created_at DESC")]
@app.post("/api/cases")
def create_case(b:CaseCreate,u=Depends(role_dep("Administrator","Lead Investigator"))):
    cid=str(uuid.uuid4()); number="DFIR-"+datetime.now().strftime("%y%m%d")+"-"+secrets.token_hex(2).upper()
    with conn() as c: c.execute("INSERT INTO cases(id,case_number,title,description,status,priority,created_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",(cid,number,b.title,b.description,"Open",b.priority,u["username"],now(),now()))
    audit(u["username"],"CASE_CREATED",number,b.title); return {"id":cid,"case_number":number,"title":b.title}
@app.get("/api/evidence")
def evidence(case_id:Optional[str]=None,u=Depends(user_dep)):
    with conn() as c:
        rows=c.execute("SELECT * FROM evidence"+(" WHERE case_id=?" if case_id else "")+" ORDER BY acquired_at DESC",((case_id,) if case_id else ())).fetchall()
        return [dict(x) for x in rows]
@app.post("/api/evidence/upload")
async def upload(case_id:str=Form(...),description:str=Form(""),source_url:str=Form(""),classification:str=Form("Forensic disk image"),examiner_timezone:str=Form("UTC"),acquisition_details:str=Form(""),file:UploadFile=File(...),u=Depends(role_dep("Administrator","Lead Investigator","Security Analyst"))):
    with conn() as c:
        if not c.execute("SELECT id FROM cases WHERE id=?",(case_id,)).fetchone(): raise HTTPException(404,"Case not found.")
    filename=Path((file.filename or "evidence.bin").replace("\\","/")).name; eid=str(uuid.uuid4()); stored=eid+".evidence"; dest=EVIDENCE/stored
    total=0; db_committed=False; working_path=None; hashes={"md5":hashlib.md5(usedforsecurity=False),"sha1":hashlib.sha1(usedforsecurity=False),"sha256":hashlib.sha256()}
    try:
        with dest.open("xb") as out:
            while True:
                chunk=await file.read(4*1024*1024)
                if not chunk: break
                total+=len(chunk)
                if total>MAX_UPLOAD: raise HTTPException(413,"Upload exceeds configured size limit.")
                for h in hashes.values(): h.update(chunk)
                out.write(chunk)
        if not total: raise HTTPException(400,"Empty file.")
        os.chmod(dest,0o444); digests={k:v.hexdigest() for k,v in hashes.items()}; digest=digests["sha256"]
        working_suffix=Path(filename).suffix or ".img"; working_name=eid+working_suffix; working_path=WORKING/working_name
        shutil.copyfile(dest,working_path); os.chmod(working_path,0o600)
        with conn() as c:
            c.execute("INSERT INTO evidence(id,case_id,filename,stored_name,description,size_bytes,sha256,acquired_at,acquired_by,status,analysis_json,md5,sha1,working_stored_name,source_url,classification,examiner_timezone,acquisition_details) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",(eid,case_id,filename,stored,description,total,digest,now(),u["username"],"Uploaded","{}",digests["md5"],digests["sha1"],working_name,source_url,classification,examiner_timezone,acquisition_details))
        db_committed=True
        custody(case_id,eid,"Evidence acquired and hashed",u["username"],f"{filename}; {total} bytes; MD5 {digests['md5']}; SHA-1 {digests['sha1']}; SHA-256 {digest}; master preserved; working copy created; source={source_url}; classification={classification}; timezone={examiner_timezone}; acquisition={acquisition_details}")
        audit(u["username"],"EVIDENCE_UPLOADED",eid,f"{filename}; hashes={json.dumps(digests)}")
        return {"id":eid,"filename":filename,"size_bytes":total,**digests,"status":"Uploaded","working_copy_created":True}
    except Exception:
        # Never delete evidence files after their database record has committed.
        if not db_committed:
            if dest.exists():
                try: os.chmod(dest,0o600); dest.unlink()
                except Exception: pass
            if working_path and working_path.exists():
                working_path.unlink(missing_ok=True)
        raise
    finally: await file.close()
@app.post("/api/evidence/{eid}/verify")
def verify(eid:str,u=Depends(role_dep("Administrator","Lead Investigator","Security Analyst"))):
    row,p=evidence_row(eid); actual=hash_file_all(EVIDENCE/row["stored_name"])
    working_path=WORKING/row["working_stored_name"] if row["working_stored_name"] else None
    working_exists=bool(working_path and working_path.is_file())
    working_hashes=hash_file_all(working_path) if working_exists else None
    expected={"md5":row["md5"],"sha1":row["sha1"],"sha256":row["sha256"]}
    matches={k:(not expected[k] or hmac.compare_digest(expected[k],actual[k])) for k in actual}
    working_matches={k:(working_exists and hmac.compare_digest(actual[k],working_hashes[k])) for k in actual}
    ok=all(matches.values()) and working_exists and all(working_matches.values())
    custody(row["case_id"],eid,"Integrity verification",u["username"],f"master_matches={matches}; working_copy_matches_master={working_matches}")
    audit(u["username"],"HASH_VERIFIED",eid,f"master_matches={matches}; working_copy_matches={working_matches}")
    return {"match":ok,"master_hashes":actual,"stored_hashes":expected,"master_matches":matches,"working_copy_exists":working_exists,"working_copy_hashes":working_hashes,"working_copy_matches_master":working_matches}
@app.post("/api/evidence/{eid}/analyze")
def analyze(eid:str,u=Depends(role_dep("Administrator","Lead Investigator","Security Analyst"))):
    row,p=evidence_row(eid,require_working=True)
    results={"image":row["filename"],"size_bytes":row["size_bytes"],"sha256":row["sha256"],"analyzed_at":now(),"tools":{},"notes":["Raw tool output must be reviewed before conclusions are made.","Tool unavailable does not mean no evidence exists."]}
    for name,args,timeout in [
        ("mmls",[p],180),("fsstat",[p],180),("fls",["-r","-p",p],600),
        ("fls",["-r","-d","-p",p],600),("fls",["-r","-m","/",p],600)]:
        exe=tool(name)
        if name=="mmls": key="partitions"
        elif name=="fsstat": key="filesystem"
        elif "-d" in args: key="deleted_files"
        elif "-m" in args: key="timeline_bodyfile"
        else: key="files"
        results["tools"][key]=run([exe]+[str(x) for x in args],timeout) if exe else {"available":False,"stdout":"","stderr":f"{name} is not installed or not on PATH."}
    partition_text=results["tools"].get("partitions",{}).get("stdout","")
    results["partitions"]=parse_mmls(partition_text)
    results["partition_examinations"]=[]
    # Run file-system and file-listing commands against each recognized partition offset.
    for part in results["partitions"][:16]:
        off=str(part["start_sector"])
        pfs=run([tool("fsstat"),"-o",off,str(p)],180) if tool("fsstat") else {"available":False,"stdout":"","stderr":"fsstat unavailable"}
        pfl=run([tool("fls"),"-o",off,"-r","-p",str(p)],600) if tool("fls") else {"available":False,"stdout":"","stderr":"fls unavailable"}
        pdel=run([tool("fls"),"-o",off,"-r","-d","-p",str(p)],600) if tool("fls") else {"available":False,"stdout":"","stderr":"fls unavailable"}
        pbody=run([tool("fls"),"-o",off,"-r","-m","/",str(p)],600) if tool("fls") else {"available":False,"stdout":"","stderr":"fls unavailable"}
        results["partition_examinations"].append({"partition":part,"filesystem":pfs,"files":pfl,"deleted_files":pdel,"timeline_bodyfile":pbody})
    body=results["tools"].get("timeline_bodyfile",{}).get("stdout","")
    listing=results["tools"].get("files",{}).get("stdout","")
    deleted=results["tools"].get("deleted_files",{}).get("stdout","")
    if results["partition_examinations"]:
        primary=results["partition_examinations"][0]
        if primary["timeline_bodyfile"].get("stdout"): body=primary["timeline_bodyfile"]["stdout"]
        if primary["files"].get("stdout"): listing=primary["files"]["stdout"]
        if primary["deleted_files"].get("stdout"): deleted=primary["deleted_files"]["stdout"]
    results["timeline_events"]=parse_bodyfile(body)
    results["triage_indicators"]=triage_from_listing(listing,deleted)
    results["correlation_note"]="These are automated triage leads from file-system output only. They do not identify a human actor or prove unauthorized intent."
    with conn() as c: c.execute("UPDATE evidence SET status='Analyzed',analysis_json=? WHERE id=?",(json.dumps(results),eid))
    custody(row["case_id"],eid,"Forensic analysis executed",u["username"],"Sleuth Kit analysis attempted; outputs stored in analysis record.")
    audit(u["username"],"EVIDENCE_ANALYZED",eid,"Sleuth Kit commands attempted")
    return results


class ExplorerQuery(BaseModel):
    partition_offset:Optional[int]=None
    include_deleted:bool=False
    limit:int=500

class KeywordQuery(BaseModel):
    query:str=Field(min_length=1,max_length=200)
    max_scan_mb:int=512
    case_sensitive:bool=False

@app.get("/api/evidence/{eid}/image-info")
def image_info(eid:str,u=Depends(user_dep)):
    row,p=evidence_row(eid,require_working=True)
    with open(p,"rb") as f: header=f.read(64)
    return {"evidence_id":eid,"filename":row["filename"],"size_bytes":p.stat().st_size,"sha256":sha(p),"working_copy":True,"header_hex":header.hex(),"header_ascii":"".join(chr(x) if 32<=x<127 else "." for x in header),"available_tools":{n:bool(tool(n)) for n in ["mmls","fsstat","fls","icat","exiftool","yara"]},"note":"Header bytes are descriptive only; identify the image format using forensic-tool output and examiner review."}

@app.post("/api/evidence/{eid}/explorer")
def explorer(eid:str,b:ExplorerQuery,u=Depends(role_dep("Administrator","Lead Investigator","Security Analyst"))):
    row,p=evidence_row(eid,require_working=True)
    if b.limit<1 or b.limit>2000: raise HTTPException(400,"Limit must be 1–2000.")
    exe=tool("fls")
    if not exe: raise HTTPException(424,"The Sleuth Kit fls executable is not installed or not on PATH.")
    args=[exe]
    if b.partition_offset is not None:
        if b.partition_offset<0: raise HTTPException(400,"Partition offset must be non-negative.")
        args += ["-o",str(b.partition_offset)]
    args += ["-r","-p"]
    if b.include_deleted: args += ["-d"]
    args += [str(p)]
    result=run(args,600)
    if result["returncode"] not in (0,None): raise HTTPException(422,result["stderr"][-3000:] or "File listing failed.")
    lines=result["stdout"].splitlines()
    return {"evidence_id":eid,"partition_offset":b.partition_offset,"include_deleted":b.include_deleted,"total_returned":len(lines),"entries":lines[:b.limit],"truncated":len(lines)>b.limit,"tool":result,"warning":"File names and inode references are leads. Validate recovered content and metadata before making findings."}

@app.post("/api/evidence/{eid}/keyword-search")
def keyword_search(eid:str,b:KeywordQuery,u=Depends(role_dep("Administrator","Lead Investigator","Security Analyst"))):
    row,p=evidence_row(eid,require_working=True)
    if b.max_scan_mb<1 or b.max_scan_mb>2048: raise HTTPException(400,"Scan limit must be 1–2048 MB.")
    if p.stat().st_size>b.max_scan_mb*1024*1024: raise HTTPException(413,"Working image exceeds the selected raw-image search limit.")
    needle=b.query.encode("utf-8")
    variants=[("UTF-8/ASCII",needle),("UTF-16LE",b.query.encode("utf-16le"))]
    if not b.case_sensitive: variants=[(label,pat.lower()) for label,pat in variants]
    hits=[]; total=0; seen_hits=set(); overlap=max(len(x[1]) for x in variants)-1; chunk_size=4*1024*1024
    with open(p,"rb") as f:
        carry=b""; base=0
        while True:
            block=f.read(chunk_size)
            if not block: break
            data=carry+block; data_base=base-len(carry)
            hay=data if b.case_sensitive else data.lower()
            for label,pat in variants:
                start=0
                while True:
                    idx=hay.find(pat,start)
                    if idx<0: break
                    absolute=data_base+idx
                    hit_key=(absolute,label)
                    if hit_key not in seen_hits:
                        seen_hits.add(hit_key); total+=1
                        if len(hits)<500: hits.append({"offset":absolute,"encoding":label,"context_hex":data[max(0,idx-24):idx+len(pat)+24].hex()})
                    start=idx+1
            base+=len(block); carry=data[-overlap:] if overlap>0 else b""
    hits.sort(key=lambda x:x["offset"])
    custody(row["case_id"],eid,"Raw image keyword search",u["username"],f"query={b.query!r}; hits={total}; max_scan_mb={b.max_scan_mb}")
    audit(u["username"],"KEYWORD_SEARCH",eid,f"query={b.query!r}; hits={total}")
    return {"query":b.query,"total_hits":total,"returned_hits":hits,"truncated":total>len(hits),"scope":"Raw working-image byte search (UTF-8/ASCII and UTF-16LE)","warning":"A raw byte hit is not a file-level attribution. Correlate offsets with filesystem metadata and inspect extracted content before drawing conclusions."}

@app.get("/api/evidence/{eid}/timeline")
def timeline(eid:str,u=Depends(user_dep)):
    row,p=evidence_row(eid)
    saved=json.loads(row["analysis_json"] or "{}")
    events=saved.get("timeline_events",[])
    return {"evidence_id":eid,"events":events,"count":len(events),"source":"Sleuth Kit bodyfile timeline saved by the most recent analysis run","note":"Filesystem timestamps may be affected by clock skew, filesystem semantics and timezone interpretation."}

@app.get("/api/evidence/{eid}/analysis")
def get_analysis(eid:str,u=Depends(user_dep)):
    row,p=evidence_row(eid); return json.loads(row["analysis_json"] or "{}")
@app.post("/api/evidence/{eid}/recover")
def recover(eid:str,b:Recover,u=Depends(role_dep("Administrator","Lead Investigator","Security Analyst"))):
    row,p=evidence_row(eid,require_working=True); exe=tool("icat")
    if not exe: raise HTTPException(424,"Install The Sleuth Kit; icat was not found.")
    if not re.fullmatch(r"[0-9]+(?:-[0-9]+)?",b.inode): raise HTTPException(400,"Invalid inode.")
    outdir=DATA/"recovered"/eid; outdir.mkdir(parents=True,exist_ok=True); out=outdir/(b.inode.replace("-","_")+"_"+secrets.token_hex(3)+".recovered")
    args=[exe]
    if b.partition_offset is not None:
        if b.partition_offset<0: raise HTTPException(400,"Offset must be non-negative.")
        args += ["-o",str(b.partition_offset)]
    args += [str(p),b.inode]
    try:
        with out.open("xb") as f: proc=subprocess.run(args,stdout=f,stderr=subprocess.PIPE,timeout=300,shell=False)
        if proc.returncode:
            out.unlink(missing_ok=True); raise HTTPException(422,proc.stderr.decode(errors="replace")[-1500:])
        digest=sha(out)
        with conn() as c:
            latest=c.execute("SELECT analysis_json FROM evidence WHERE id=?",(eid,)).fetchone()
            saved=json.loads(latest["analysis_json"] or "{}")
            saved.setdefault("recovered_files",[]).append({"inode":b.inode,"filename":out.name,"size_bytes":out.stat().st_size,"sha256":digest,"recovered_at":now()})
            c.execute("UPDATE evidence SET analysis_json=? WHERE id=?",(json.dumps(saved),eid))
        custody(row["case_id"],eid,"File recovered",u["username"],f"inode={b.inode}; sha256={digest}")
        audit(u["username"],"FILE_RECOVERED",eid,f"inode={b.inode}")
        return {"inode":b.inode,"filename":out.name,"size_bytes":out.stat().st_size,"sha256":digest,"download_url":f"/api/recovered/{eid}/{out.name}"}
    except subprocess.TimeoutExpired: out.unlink(missing_ok=True); raise HTTPException(408,"Recovery timed out.")
@app.get("/api/recovered/{eid}/{filename}")
def recovered(eid:str,filename:str,u=Depends(user_dep)):
    if not re.fullmatch(r"[0-9a-fA-F-]{36}",eid): raise HTTPException(400,"Invalid evidence ID.")
    evidence_row(eid)
    if Path(filename).name!=filename or filename in (".",".."): raise HTTPException(400,"Invalid name.")
    root=(DATA/"recovered"/eid).resolve()
    p=(root/filename).resolve()
    if p.parent!=root or not p.is_file(): raise HTTPException(404,"Recovered file not found.")
    return FileResponse(p,filename=filename)
@app.post("/api/evidence/{eid}/metadata")
def metadata(eid:str,b:Recover,u=Depends(role_dep("Administrator","Lead Investigator","Security Analyst"))):
    row,p=evidence_row(eid,require_working=True); icat=tool("icat"); exif=tool("exiftool")
    if not icat or not exif: raise HTTPException(424,"Both Sleuth Kit icat and ExifTool must be installed.")
    if not re.fullmatch(r"[0-9]+(?:-[0-9]+)?",b.inode): raise HTTPException(400,"Invalid inode.")
    args=[icat]+(["-o",str(b.partition_offset)] if b.partition_offset is not None else [])+[str(p),b.inode]
    with tempfile.NamedTemporaryFile(delete=False,suffix=".extracted") as tmp:
        tmp_path=Path(tmp.name)
    try:
        with tmp_path.open("wb") as output:
            proc=subprocess.run(args,stdout=output,stderr=subprocess.PIPE,timeout=300,shell=False)
        if proc.returncode: raise HTTPException(422,proc.stderr.decode(errors="replace")[-1500:])
        result=run([exif,"-json","-G","-a",str(tmp_path)],120)
        try: parsed=json.loads(result["stdout"])
        except Exception: parsed=result["stdout"]
        with conn() as c:
            latest=c.execute("SELECT analysis_json FROM evidence WHERE id=?",(eid,)).fetchone()
            saved=json.loads(latest["analysis_json"] or "{}")
            saved.setdefault("metadata_results",[]).append({"inode":b.inode,"metadata":parsed,"extracted_at":now()})
            c.execute("UPDATE evidence SET analysis_json=? WHERE id=?",(json.dumps(saved),eid))
        audit(u["username"],"METADATA_EXTRACTED",eid,f"inode={b.inode}")
        return {"inode":b.inode,"metadata":parsed,"tool":result}
    finally: tmp_path.unlink(missing_ok=True)
@app.post("/api/evidence/{eid}/yara")
def yara(eid:str,b:YaraScan,u=Depends(role_dep("Administrator","Lead Investigator","Security Analyst"))):
    row,p=evidence_row(eid,require_working=True); exe=tool("yara")
    if not exe: raise HTTPException(424,"YARA is not installed or not on PATH.")
    if b.max_scan_mb<1 or b.max_scan_mb>2048: raise HTTPException(400,"Scan limit must be 1–2048 MB.")
    if row["size_bytes"]>b.max_scan_mb*1024*1024: raise HTTPException(413,"Image exceeds selected YARA scan limit.")
    rules=b.rules_text.strip() or ('rule Starter_Suspicious_Strings { strings: $a = "mimikatz" ascii nocase $b = "powershell" ascii nocase condition: any of them }')
    rulefile=DATA/("scan_"+uuid.uuid4().hex+".yar"); rulefile.write_text(rules,encoding="utf-8")
    try:
        result=run([exe,"-s",str(rulefile),str(p)],600)
        with conn() as c:
            latest=c.execute("SELECT analysis_json FROM evidence WHERE id=?",(eid,)).fetchone()
            saved=json.loads(latest["analysis_json"] or "{}")
            saved.setdefault("yara_results",[]).append({"result":result,"scanned_at":now()})
            c.execute("UPDATE evidence SET analysis_json=? WHERE id=?",(json.dumps(saved),eid))
        audit(u["username"],"YARA_SCAN",eid,f"rc={result['returncode']}")
        return {"result":result,"warning":"YARA matches are leads for manual validation, not proof of malicious behavior."}
    finally: rulefile.unlink(missing_ok=True)
@app.get("/api/evidence/{eid}/hashes")
def evidence_hashes(eid:str,u=Depends(user_dep)):
    row,p=evidence_row(eid)
    master=hash_file_all(EVIDENCE/row["stored_name"])
    wp=WORKING/row["working_stored_name"] if row["working_stored_name"] else None
    working=hash_file_all(wp) if wp and wp.exists() else None
    return {"evidence_id":eid,"master":master,"working_copy":working,"stored_at_acquisition":{"md5":row["md5"],"sha1":row["sha1"],"sha256":row["sha256"]},"expected_ground_truth":json.loads(row["expected_hashes_json"] or "{}")}

@app.post("/api/evidence/{eid}/ground-truth")
def compare_ground_truth(eid:str,b:GroundTruth,u=Depends(role_dep("Administrator","Lead Investigator","Security Analyst"))):
    row,p=evidence_row(eid); actual=hash_file_all(EVIDENCE/row["stored_name"])
    supplied={k:(getattr(b,k) or "").strip().lower() for k in ("md5","sha1","sha256")}
    for k,v in supplied.items():
        if v and not re.fullmatch(r"[0-9a-f]+",v): raise HTTPException(400,f"Invalid {k.upper()} value.")
        if v and len(v)!={"md5":32,"sha1":40,"sha256":64}[k]: raise HTTPException(400,f"{k.upper()} must contain { {'md5':32,'sha1':40,'sha256':64}[k] } hexadecimal characters.")
    if not any(supplied.values()): raise HTTPException(400,"Enter at least one official ground-truth hash.")
    comparisons={k:{"expected":v,"actual":actual[k],"match":hmac.compare_digest(v,actual[k])} for k,v in supplied.items() if v}
    result={"source_label":b.source_label,"source_url":b.source_url,"hashes":supplied,"comparisons":comparisons,"all_match":all(x["match"] for x in comparisons.values()),"checked_at":now()}
    with conn() as c: c.execute("UPDATE evidence SET expected_hashes_json=? WHERE id=?",(json.dumps(result),eid))
    custody(row["case_id"],eid,"NIST ground-truth hash comparison",u["username"],json.dumps(result))
    audit(u["username"],"GROUND_TRUTH_COMPARE",eid,json.dumps(result))
    return result

@app.post("/api/evidence/{eid}/ground-truth/import")
async def import_ground_truth(eid:str,file:UploadFile=File(...),source_url:str=Form(""),u=Depends(role_dep("Administrator","Lead Investigator","Security Analyst"))):
    data=await file.read(1024*1024+1)
    if not data or len(data)>1024*1024: raise HTTPException(413,"Ground-truth file must be 1 byte–1 MB.")
    try:
        if Path(file.filename or "").suffix.lower()==".json": payload=json.loads(data.decode("utf-8-sig"))
        else:
            import csv,io
            rows=list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
            if not rows: raise ValueError("CSV must contain a header row and at least one data row.")
            payload=rows[0]
        if isinstance(payload,list): payload=payload[0] if payload else {}
        if not isinstance(payload,dict): raise ValueError("Expected a JSON object or CSV row.")
        normalized={str(k).strip().lower().replace("-","").replace("_",""):v for k,v in payload.items()}
        values={"md5":normalized.get("md5"),"sha1":normalized.get("sha1"),"sha256":normalized.get("sha256")}
        if not any(values.values()): raise ValueError("No md5, sha1, or sha256 column/key found.")
    except Exception as ex: raise HTTPException(400,f"Could not read ground-truth file: {ex}")
    return compare_ground_truth(eid,GroundTruth(md5=str(values["md5"] or ""),sha1=str(values["sha1"] or ""),sha256=str(values["sha256"] or ""),source_url=source_url,source_label=f"Imported from {Path(file.filename or 'ground-truth').name}"),u)

@app.post("/api/cases/{cid}/nist-context")
def save_nist_context(cid:str,b:CaseContext,u=Depends(role_dep("Administrator","Lead Investigator"))):
    with conn() as c:
        if not c.execute("SELECT 1 FROM cases WHERE id=?",(cid,)).fetchone(): raise HTTPException(404,"Case not found.")
        c.execute("UPDATE cases SET scenario=?,source_url=?,case_reference=?,examiner_timezone=? WHERE id=?",(b.scenario,b.source_url,b.case_reference,b.examiner_timezone,cid))
    audit(u["username"],"NIST_CASE_CONTEXT",cid,json.dumps(b.dict()))
    return {"status":"saved","case_id":cid,**b.dict()}

@app.post("/api/evidence/{eid}/activity")
def record_activity(eid:str,b:ActivityRecord,u=Depends(role_dep("Administrator","Lead Investigator","Security Analyst"))):
    row,p=evidence_row(eid)
    note=f"{b.notes}; examiner_timezone={b.examiner_timezone}; recorded_utc={now()}"
    digest=custody(row["case_id"],eid,b.action,u["username"],note)
    audit(u["username"],"EXAMINATION_ACTIVITY",eid,note)
    return {"status":"recorded","record_hash":digest,"recorded_utc":now(),"examiner_timezone":b.examiner_timezone}

@app.post("/api/evidence/{eid}/artifacts/browser")
async def import_browser_artifact(eid:str,file:UploadFile=File(...),browser:str=Form("auto"),u=Depends(role_dep("Administrator","Lead Investigator","Security Analyst"))):
    row,p=evidence_row(eid); data=await file.read(100*1024*1024+1)
    if not data or len(data)>100*1024*1024: raise HTTPException(413,"Browser database must be 1 byte–100 MB.")
    tmp=DATA/("browser_"+uuid.uuid4().hex+".sqlite")
    tmp.write_bytes(data); parsed={"browser":browser,"history":[],"downloads":[],"limitations":[]}; db=None
    try:
        db=sqlite3.connect(f"file:{tmp.as_posix()}?mode=ro",uri=True); db.row_factory=sqlite3.Row
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if browser in ("auto","chrome","chromium") and "urls" in tables:
            parsed["browser"]="Chrome/Chromium"
            parsed["history"]=[dict(x) for x in db.execute("SELECT url,title,last_visit_time,visit_count FROM urls ORDER BY last_visit_time DESC LIMIT 5000")]
            if "downloads" in tables: parsed["downloads"]=[dict(x) for x in db.execute("SELECT * FROM downloads LIMIT 2000")]
        elif browser in ("auto","firefox") and "moz_places" in tables:
            parsed["browser"]="Firefox"
            parsed["history"]=[dict(x) for x in db.execute("SELECT url,title,visit_count,last_visit_date FROM moz_places ORDER BY last_visit_date DESC LIMIT 5000")]
            if "moz_downloads" in tables: parsed["downloads"]=[dict(x) for x in db.execute("SELECT * FROM moz_downloads LIMIT 2000")]
        else:
            raise HTTPException(422,"Could not identify Chrome/Chromium or Firefox history database schema.")
        parsed["limitations"].append("Browser records are leads. Validate timestamps, profile identity, database integrity, and source-system timezone before attributing activity.")
    except sqlite3.DatabaseError as ex: raise HTTPException(422,f"Invalid or unsupported browser SQLite database: {ex}")
    finally:
        if db is not None: db.close()
        tmp.unlink(missing_ok=True)
    aid=str(uuid.uuid4()); stored=aid+".sqlite"; dest=IMPORTS/stored; dest.write_bytes(data); digest=hashlib.sha256(data).hexdigest()
    with conn() as c: c.execute("INSERT INTO forensic_artifacts VALUES(?,?,?,?,?,?,?,?,?,?)",(aid,row["case_id"],eid,"browser",Path((file.filename or "browser.sqlite").replace("\\","/")).name,stored,digest,json.dumps(parsed),now(),u["username"]))
    custody(row["case_id"],eid,"Browser artifact imported and parsed",u["username"],f"{file.filename}; sha256={digest}; browser={parsed['browser']}; history={len(parsed['history'])}; downloads={len(parsed['downloads'])}")
    audit(u["username"],"BROWSER_ARTIFACT_IMPORTED",eid,f"{file.filename}; sha256={digest}")
    return {"id":aid,"sha256":digest,"parsed":parsed}

@app.post("/api/evidence/{eid}/artifacts/communication")
async def import_communication_artifact(eid:str,file:UploadFile=File(...),u=Depends(role_dep("Administrator","Lead Investigator","Security Analyst"))):
    row,p=evidence_row(eid); data=await file.read(50*1024*1024+1)
    if not data or len(data)>50*1024*1024: raise HTTPException(413,"Communication artifact must be 1 byte–50 MB.")
    raw=data.decode("utf-8",errors="replace"); parsed={"filename":Path((file.filename or "artifact").replace("\\","/")).name,"format":Path(file.filename or "").suffix.lower(),"messages":[],"indicators":[]}
    if parsed["format"]==".eml":
        from email import policy
        from email.parser import BytesParser
        msg=BytesParser(policy=policy.default).parsebytes(data)
        parsed["messages"].append({"subject":str(msg.get("subject","")),"from":str(msg.get("from","")),"to":str(msg.get("to","")),"date":str(msg.get("date","")),"message_id":str(msg.get("message-id",""))})
    elif parsed["format"]==".mbox":
        import mailbox
        temp=IMPORTS/(uuid.uuid4().hex+".mbox"); temp.write_bytes(data)
        try:
            box=mailbox.mbox(str(temp))
            for i,msg in enumerate(box):
                if i>=1000: break
                parsed["messages"].append({"subject":str(msg.get("subject","")),"from":str(msg.get("from","")),"to":str(msg.get("to","")),"date":str(msg.get("date","")),"message_id":str(msg.get("message-id",""))})
        finally: temp.unlink(missing_ok=True)
    else:
        parsed["messages"].append({"text_preview":raw[:20000]})
        parsed["limitations" ]=["Text/CSV/JSON input is retained as a preview; it is not semantically decoded as a chat protocol."]
    parsed["indicators"]={"email_addresses":sorted(set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",raw)))[:500],"urls":sorted(set(re.findall(r"https?://[^\s<>\"']+",raw)))[:500]}
    aid=str(uuid.uuid4()); suffix=Path(file.filename or "artifact.bin").suffix[:12]; stored=aid+suffix; (IMPORTS/stored).write_bytes(data); digest=hashlib.sha256(data).hexdigest()
    with conn() as c: c.execute("INSERT INTO forensic_artifacts VALUES(?,?,?,?,?,?,?,?,?,?)",(aid,row["case_id"],eid,"communication",Path((file.filename or "artifact").replace("\\","/")).name,stored,digest,json.dumps(parsed),now(),u["username"]))
    custody(row["case_id"],eid,"Communication artifact imported and parsed",u["username"],f"{file.filename}; sha256={digest}; parsed_records={len(parsed['messages'])}")
    audit(u["username"],"COMMUNICATION_ARTIFACT_IMPORTED",eid,f"{file.filename}; sha256={digest}")
    return {"id":aid,"sha256":digest,"parsed":parsed}

@app.post("/api/evidence/{eid}/examination-import")
async def import_external_examination(eid:str,tool_name:str=Form(...),report_type:str=Form("Other"),source_reference:str=Form(""),notes:str=Form(""),file:UploadFile=File(...),u=Depends(role_dep("Administrator","Lead Investigator","Security Analyst"))):
    row,p=evidence_row(eid); data=await file.read(100*1024*1024+1)
    if not data or len(data)>100*1024*1024: raise HTTPException(413,"Examination export must be 1 byte–100 MB.")
    iid=str(uuid.uuid4()); suffix=Path(file.filename or "export.txt").suffix[:12]; stored=iid+suffix; (IMPORTS/stored).write_bytes(data); digest=hashlib.sha256(data).hexdigest()
    with conn() as c: c.execute("INSERT INTO examination_imports VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",(iid,row["case_id"],eid,tool_name,report_type,source_reference,Path((file.filename or "export").replace("\\","/")).name,stored,digest,notes,now(),u["username"]))
    custody(row["case_id"],eid,f"{tool_name} examination export imported",u["username"],f"{report_type}; {file.filename}; sha256={digest}; reference={source_reference}; {notes}")
    audit(u["username"],"EXTERNAL_EXAMINATION_IMPORTED",eid,f"tool={tool_name}; sha256={digest}")
    return {"id":iid,"tool_name":tool_name,"filename":file.filename,"sha256":digest,"status":"linked to evidence"}

@app.get("/api/evidence/{eid}/artifacts")
def list_artifacts(eid:str,u=Depends(user_dep)):
    evidence_row(eid)
    with conn() as c:
        rows=c.execute("SELECT * FROM forensic_artifacts WHERE evidence_id=? ORDER BY created_at",(eid,)).fetchall()
        imports=c.execute("SELECT * FROM examination_imports WHERE evidence_id=? ORDER BY created_at",(eid,)).fetchall()
    return {"artifacts":[{**dict(x),"parsed":json.loads(x["parsed_json"] or "{}")} for x in rows],"examination_imports":[dict(x) for x in imports]}

@app.post("/api/findings")
def add_finding(b:Finding,u=Depends(role_dep("Administrator","Lead Investigator","Security Analyst"))):
    with conn() as c:
        if not c.execute("SELECT 1 FROM cases WHERE id=?",(b.case_id,)).fetchone(): raise HTTPException(404,"Case not found.")
        if b.evidence_id and not c.execute("SELECT 1 FROM evidence WHERE id=? AND case_id=?",(b.evidence_id,b.case_id)).fetchone(): raise HTTPException(400,"Evidence must belong to the selected case.")
        fid=str(uuid.uuid4()); c.execute("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?,?)",(fid,b.case_id,b.evidence_id,b.title,b.severity,b.category,b.description,b.source_reference,u["username"],now()))
    audit(u["username"],"FINDING_CREATED",fid,b.title); return {"id":fid,"status":"created"}
@app.get("/api/findings")
def findings(case_id:Optional[str]=None,u=Depends(user_dep)):
    with conn() as c: return [dict(x) for x in c.execute("SELECT * FROM findings"+(" WHERE case_id=?" if case_id else "")+" ORDER BY created_at DESC",((case_id,) if case_id else ()))]
@app.post("/api/custody")
def add_custody(b:Custody,u=Depends(role_dep("Administrator","Lead Investigator"))):
    row,p=evidence_row(b.evidence_id); custody_notes=f"{b.notes}; examiner_timezone={b.examiner_timezone}; recorded_utc={now()}"
    digest=custody(row["case_id"],b.evidence_id,b.action,u["username"],custody_notes)
    audit(u["username"],"CUSTODY_EVENT",b.evidence_id,custody_notes); return {"record_hash":digest,"status":"recorded"}
@app.get("/api/custody/{eid}")
def custody_list(eid:str,u=Depends(user_dep)):
    evidence_row(eid)
    with conn() as c: return [dict(x) for x in c.execute("SELECT * FROM custody WHERE evidence_id=? ORDER BY event_time, rowid",(eid,))]
@app.get("/api/custody/{eid}/verify")
def verify_custody(eid:str,u=Depends(user_dep)):
    evidence_row(eid)
    with conn() as c: rows=c.execute("SELECT * FROM custody WHERE evidence_id=? ORDER BY event_time, rowid",(eid,)).fetchall()
    previous=None; checks=[]
    for row in rows:
        material="|".join([row["case_id"],row["evidence_id"],row["action"],row["person"],row["notes"],row["event_time"],previous or ""])
        calculated=hashlib.sha256(material.encode()).hexdigest()
        valid=(calculated==row["record_hash"] and row["previous_hash"]==previous)
        checks.append({"record_id":row["id"],"valid":valid,"stored_hash":row["record_hash"],"calculated_hash":calculated})
        previous=row["record_hash"]
    return {"valid":bool(checks) and all(x["valid"] for x in checks),"records_checked":len(checks),"checks":checks,"warning":None if checks else "No custody records exist for this evidence."}
@app.post("/api/cases/{cid}/screenshots")
async def screenshot(cid:str,caption:str=Form(""),file:UploadFile=File(...),u=Depends(role_dep("Administrator","Lead Investigator","Security Analyst"))):
    with conn() as c:
        if not c.execute("SELECT 1 FROM cases WHERE id=?",(cid,)).fetchone(): raise HTTPException(404,"Case not found.")
    suffix=Path(file.filename or "").suffix.lower()
    if suffix not in (".png",".jpg",".jpeg",".webp"): raise HTTPException(400,"Use PNG, JPG, JPEG, or WEBP.")
    data=await file.read(15*1024*1024+1)
    if not data or len(data)>15*1024*1024: raise HTTPException(413,"Screenshot empty or larger than 15 MB.")
    sid=str(uuid.uuid4()); stored=sid+suffix; (SHOTS/stored).write_bytes(data)
    with conn() as c: c.execute("INSERT INTO screenshots VALUES(?,?,?,?,?,?,?)",(sid,cid,Path(file.filename.replace("\\","/")).name,stored,caption,now(),u["username"]))
    audit(u["username"],"SCREENSHOT_ATTACHED",sid,caption); return {"id":sid,"filename":file.filename}
@app.get("/api/users")
def list_users(u=Depends(role_dep("Administrator"))):
    with conn() as c: return [{"id":x["id"],"username":x["username"],"role":x["role"],"created_at":x["created_at"]} for x in c.execute("SELECT * FROM users ORDER BY created_at")]
@app.post("/api/users")
def create_user(b:UserCreate,u=Depends(role_dep("Administrator"))):
    if b.role not in ["Administrator","Lead Investigator","Security Analyst","Read-Only Auditor"]:
        raise HTTPException(400,"Invalid role.")
    uid=str(uuid.uuid4())
    try:
        with conn() as c: c.execute("INSERT INTO users VALUES(?,?,?,?,?)",(uid,b.username,pw_hash(b.password),b.role,now()))
    except sqlite3.IntegrityError: raise HTTPException(409,"Username already exists.")
    audit(u["username"],"USER_CREATED",b.username,b.role)
    return {"id":uid,"username":b.username,"role":b.role}
@app.get("/api/audit")
def audit_list(u=Depends(role_dep("Administrator","Lead Investigator"))):
    with conn() as c: return [dict(x) for x in c.execute("SELECT * FROM audit ORDER BY event_time DESC LIMIT 300")]
@app.get("/api/tools")
def tools_status(u=Depends(user_dep)): return {n:{"available":bool(tool(n)),"path":tool(n)} for n in ["mmls","fsstat","fls","icat","exiftool","yara"]}
@app.get("/api/reports/{cid}.pdf")
def report(cid:str,u=Depends(user_dep)):
    with conn() as c:
        case=c.execute("SELECT * FROM cases WHERE id=?",(cid,)).fetchone()
        if not case: raise HTTPException(404,"Case not found.")
        ev=c.execute("SELECT * FROM evidence WHERE case_id=?",(cid,)).fetchall()
        fs=c.execute("SELECT * FROM findings WHERE case_id=?",(cid,)).fetchall()
        cs=c.execute("SELECT * FROM custody WHERE case_id=? ORDER BY event_time, rowid",(cid,)).fetchall()
        ss=c.execute("SELECT * FROM screenshots WHERE case_id=? ORDER BY created_at",(cid,)).fetchall()
    out=DATA/("report_"+cid+".pdf"); styles=getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Tiny",parent=styles["BodyText"],fontSize=7,leading=9))
    story=[Paragraph("DIGITAL FORENSICS INVESTIGATION REPORT",styles["Title"]),Spacer(1,4*mm),
      Paragraph(f"<b>Case:</b> {esc(case['case_number'])} — {esc(case['title'])}",styles["Heading2"]),
      Paragraph(f"<b>Status:</b> {case['status']} &nbsp; <b>Priority:</b> {case['priority']} &nbsp; <b>Generated:</b> {now()}",styles["BodyText"]),
      Paragraph("1. Scope and case description",styles["Heading2"]),Paragraph(esc(case["description"] or "No description supplied."),styles["BodyText"]),
      Paragraph(f"<b>Scenario:</b> {esc(case['scenario'] or 'Not recorded')} &nbsp; <b>CFReDS reference:</b> {esc(case['case_reference'] or 'Not recorded')} &nbsp; <b>Examiner timezone:</b> {esc(case['examiner_timezone'] or 'Not recorded')}",styles["Tiny"]),
      Paragraph(f"<b>Source URL:</b> {esc(case['source_url'] or 'Not recorded')}",styles["Tiny"]),
      Paragraph("2. Evidence inventory",styles["Heading2"])]
    rows=[["ID","Filename","Bytes","MD5 / SHA-1 / SHA-256","Status"]]
    for e in ev:
        rows.append([e["id"][:8],e["filename"],str(e["size_bytes"]),Paragraph("MD5: "+esc(e["md5"] or "")+"<br/>SHA-1: "+esc(e["sha1"] or "")+"<br/>SHA-256: "+esc(e["sha256"]),styles["Tiny"]),e["status"]])
    if len(rows)==1: rows.append(["—","No evidence uploaded","—","—","—"])
    t=Table(rows,colWidths=[18*mm,38*mm,18*mm,75*mm,20*mm],repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#102746")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.grey),("FONTSIZE",(0,0),(-1,-1),7),("VALIGN",(0,0),(-1,-1),"TOP")]))
    story += [t]
    for e in ev:
        story.append(Paragraph(f"<b>Evidence {esc(e['id'])}</b> — acquired by {esc(e['acquired_by'])} at {esc(e['acquired_at'])} UTC; classification {esc(e['classification'] or 'Not recorded')}; examiner timezone {esc(e['examiner_timezone'] or 'Not recorded')}; source {esc(e['source_url'] or 'Not recorded')}; acquisition details: {esc(e['acquisition_details'] or 'Not recorded')}.",styles["Tiny"]))
    for e in ev:
        try: gt=json.loads(e["expected_hashes_json"] or "{}")
        except Exception: gt={}
        if gt:
            story.append(Paragraph(f"Ground-truth comparison for {esc(e['filename'])}: {esc(gt.get('source_label',''))}; all_match={esc(gt.get('all_match'))}; checked={esc(gt.get('checked_at'))}.",styles["Tiny"]))
            for alg,comp in gt.get("comparisons",{}).items(): story.append(Paragraph(f"{alg.upper()}: expected {esc(comp.get('expected'))}; actual {esc(comp.get('actual'))}; match={esc(comp.get('match'))}.",styles["Tiny"]))
    story += [Paragraph("3. Examination summary",styles["Heading2"])]
    for e in ev:
        try: a=json.loads(e["analysis_json"] or "{}")
        except Exception: a={}
        if a:
            story.append(Paragraph(f"<b>{esc(e['filename'])}</b>: {len(a.get('partitions',[]))} partition(s) parsed; {len(a.get('timeline_events',[]))} timeline event(s); {len(a.get('triage_indicators',[]))} triage indicator(s).",styles["BodyText"]))
            for part in a.get("partitions",[])[:12]:
                story.append(Paragraph(f"Partition {part.get('slot')}: start sector {part.get('start_sector')}, length {part.get('length_sectors')}, {esc(part.get('description'))}",styles["Tiny"]))
            for key,val in a.get("tools",{}).items():
                story.append(Paragraph(f"{key}: {'available' if val.get('available') else 'unavailable'}; exit code {val.get('returncode')}",styles["Tiny"]))
            for m in a.get("metadata_results",[]):
                story.append(Paragraph(f"Metadata extracted from inode {m.get('inode')} at {m.get('extracted_at')}.",styles["Tiny"]))
            for y in a.get("yara_results",[]):
                story.append(Paragraph(f"YARA scan at {y.get('scanned_at')}; exit code {y.get('result',{}).get('returncode')}. Review raw results and validate every match.",styles["Tiny"]))
            for r in a.get("recovered_files",[]):
                story.append(Paragraph(f"Recovered inode {r.get('inode')} to {r.get('filename')}; SHA-256 {r.get('sha256')}.",styles["Tiny"]))
    story += [Paragraph("4. Imported artifacts and external examinations",styles["Heading2"])]
    with conn() as c:
        artifacts=c.execute("SELECT * FROM forensic_artifacts WHERE case_id=? ORDER BY created_at",(cid,)).fetchall()
        imports=c.execute("SELECT * FROM examination_imports WHERE case_id=? ORDER BY created_at",(cid,)).fetchall()
    for a in artifacts:
        try: parsed=json.loads(a["parsed_json"] or "{}")
        except Exception: parsed={}
        story.append(Paragraph(f"{esc(a['artifact_type'])}: {esc(a['filename'])}; SHA-256 {esc(a['sha256'])}; {len(parsed.get('history',[]))} browser history entries; {len(parsed.get('messages',[]))} communication records.",styles["Tiny"]))
    for x in imports:
        story.append(Paragraph(f"External examination: {esc(x['tool_name'])}; {esc(x['report_type'])}; {esc(x['filename'])}; SHA-256 {esc(x['sha256'])}; reference {esc(x['source_reference'])}.",styles["Tiny"]))
    story += [Paragraph("5. Findings",styles["Heading2"])]
    for i,f in enumerate(fs,1):
        story += [Paragraph(f"<b>{i}. [{esc(f['severity'])}] {esc(f['title'])}</b> — {esc(f['category'])}",styles["BodyText"]),Paragraph(esc(f["description"]),styles["BodyText"])]
        if f["source_reference"]: story.append(Paragraph("Evidence reference: "+esc(f["source_reference"]),styles["Tiny"]))
    if not fs: story.append(Paragraph("No findings have been recorded. This does not establish that no suspicious activity occurred.",styles["BodyText"]))
    story.append(Paragraph("6. Chain of custody",styles["Heading2"]))
    cr=[["UTC time","Evidence","Action","Person","Record hash"]]
    for x in cs: cr.append([x["event_time"],x["evidence_id"][:8],x["action"],x["person"],Paragraph(x["record_hash"],styles["Tiny"])])
    if len(cr)==1: cr.append(["—","—","No custody records","—","—"])
    ct=Table(cr,colWidths=[31*mm,20*mm,43*mm,22*mm,53*mm],repeatRows=1)
    ct.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#102746")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),.3,colors.grey),("FONTSIZE",(0,0),(-1,-1),7),("VALIGN",(0,0),(-1,-1),"TOP")]))
    story.append(ct); story.append(Paragraph("7. Screenshots",styles["Heading2"]))
    for s in ss:
        story.append(Paragraph(esc(s["caption"] or s["filename"]),styles["BodyText"]))
        try: story.append(RLImage(str(SHOTS/s["stored_name"]),width=145*mm,height=80*mm,kind="proportional"))
        except Exception: pass
    story += [Paragraph("8. Limitations",styles["Heading2"]),Paragraph("This report summarizes records stored in the portal. Tool outputs require examiner review. A timestamp, filename, metadata value, or YARA match alone does not prove who performed an action or establish malicious intent. Record acquisition method, tool versions, time zone, examiner actions, and independent corroboration in the case notes.",styles["BodyText"]),Spacer(1,4*mm),Paragraph("Examiner: "+esc(u["username"]),styles["BodyText"])]
    SimpleDocTemplate(str(out),pagesize=A4,rightMargin=14*mm,leftMargin=14*mm,topMargin=14*mm,bottomMargin=14*mm).build(story)
    audit(u["username"],"REPORT_GENERATED",case["case_number"],"PDF created")
    return FileResponse(out,filename=case["case_number"]+"_Forensic_Report.pdf",media_type="application/pdf")
