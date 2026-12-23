"""小狗密钥库核心：本地加密密钥管理。

加密方案（诚实标注）：
- 若环境装有 cryptography 库：优先 AES-256-GCM（AEAD）。
- 否则纯标准库：PBKDF2-HMAC-SHA256 派生密钥 + HMAC-SHA256 计数器流加密
  + Encrypt-then-MAC（HMAC-SHA256 认证）。这是自研组合、非 AES，
  安全性依赖主口令强度与实现正确性；README 明示，高敏感场景建议装
  cryptography 或使用专业工具（Vault/Infisical/1Password 等）。
密钥库文件只存密文；审计日志永不记录密钥值；列表默认掩码显示。
"""
import base64, csv, hashlib, hmac, io, json, os, re, secrets as _secrets, time

FORMAT="puppy-secrets-vault"; FORMAT_VERSION=1
PBKDF2_ITERATIONS=200_000
KEY_RE=re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
NAME_RE=re.compile(r"^[\w\u4e00-\u9fff][\w\u4e00-\u9fff ._-]*$")

def _b64(b): return base64.b64encode(b).decode()
def _unb64(s): return base64.b64decode(s.encode())
def crypto_backend():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa
        return "AES-256-GCM (cryptography)"
    except Exception:
        return "HMAC-SHA256-CTR + Encrypt-then-MAC（纯标准库自研组合，非 AES）"
def _derive(password,salt,iterations=PBKDF2_ITERATIONS):
    return hashlib.pbkdf2_hmac("sha256",password.encode(),salt,iterations,dklen=64)
def _keystream(enc_key,nonce,length):
    out=bytearray(); counter=0
    while len(out)<length:
        out+=hmac.new(enc_key,nonce+counter.to_bytes(8,"big"),hashlib.sha256).digest()
        counter+=1
    return bytes(out[:length])
def encrypt_blob(password,plaintext:bytes):
    if not password: raise ValueError("主口令不能为空")
    salt=_secrets.token_bytes(16); nonce=_secrets.token_bytes(16)
    backend=crypto_backend()
    if backend.startswith("AES"):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        key=_derive(password,salt)[:32]
        ct=AESGCM(key).encrypt(nonce[:12],plaintext,None)
        return {"format":FORMAT,"version":FORMAT_VERSION,"algorithm":backend,
                "kdf":"PBKDF2-HMAC-SHA256","iterations":PBKDF2_ITERATIONS,
                "salt":_b64(salt),"nonce":_b64(nonce[:12]),"ciphertext":_b64(ct),"mac":""}
    master=_derive(password,salt)
    enc_key=hmac.new(master,b"puppy-secrets-enc",hashlib.sha256).digest()
    mac_key=hmac.new(master,b"puppy-secrets-mac",hashlib.sha256).digest()
    stream=_keystream(enc_key,nonce,len(plaintext))
    ct=bytes(a^b for a,b in zip(plaintext,stream))
    mac=hmac.new(mac_key,salt+nonce+ct,hashlib.sha256).digest()
    return {"format":FORMAT,"version":FORMAT_VERSION,"algorithm":backend,
            "kdf":"PBKDF2-HMAC-SHA256","iterations":PBKDF2_ITERATIONS,
            "salt":_b64(salt),"nonce":_b64(nonce),"ciphertext":_b64(ct),"mac":_b64(mac)}
def decrypt_blob(password,blob):
    if blob.get("format")!=FORMAT: raise ValueError("不是小狗密钥库文件（format 不匹配）")
    salt,nonce,ct=_unb64(blob["salt"]),_unb64(blob["nonce"]),_unb64(blob["ciphertext"])
    iterations=int(blob.get("iterations",PBKDF2_ITERATIONS))
    if str(blob.get("algorithm","")).startswith("AES"):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except Exception:
            raise ValueError("此密钥库用 AES-256-GCM 加密，当前环境未装 cryptography，无法打开（pip install cryptography）")
        key=_derive(password,salt,iterations)[:32]
        try: return AESGCM(key).decrypt(nonce,ct,None)
        except Exception: raise ValueError("主口令错误或密钥库文件已损坏（认证失败）")
    master=_derive(password,salt,iterations)
    mac_key=hmac.new(master,b"puppy-secrets-mac",hashlib.sha256).digest()
    expect=hmac.new(mac_key,salt+nonce+ct,hashlib.sha256).digest()
    if not hmac.compare_digest(expect,_unb64(blob.get("mac",""))):
        raise ValueError("主口令错误或密钥库文件已损坏（MAC 认证失败）")
    enc_key=hmac.new(master,b"puppy-secrets-enc",hashlib.sha256).digest()
    stream=_keystream(enc_key,nonce,len(ct))
    return bytes(a^b for a,b in zip(ct,stream))

def mask(value,visible=2):
    if value is None: return ""
    v=str(value)
    if len(v)<=visible*2: return "•"*max(4,len(v))
    return v[:visible]+"•"*(min(12,len(v)-visible*2))+v[-visible:]
def check_value_strength(value):
    """弱值提示（不阻止保存，只警告）：太短/占位符/常见弱口令。"""
    warnings=[]; v=str(value)
    if len(v)<8: warnings.append("长度<8，偏弱")
    if v.lower() in ("password","123456","changeme","secret","test","admin","letmein"): warnings.append("常见弱值")
    if re.search(r"(your[_-]?|xxx|placeholder|example|todo)",v,re.I): warnings.append("疑似占位符，未填真值")
    return warnings

class Vault:
    """项目 → 环境 → 密钥。每次修改留版本历史；所有操作写审计（不记值）。"""
    def __init__(self,path,password,data=None):
        self.path=path; self._password=password
        self.data=data or {"projects":{},"audit":[]}
    @classmethod
    def create(cls,path,password,overwrite=False):
        if os.path.isfile(path) and not overwrite:
            raise ValueError(f"密钥库已存在: {path}（overwrite=True 才会覆盖，慎用）")
        if len(password or "")<8: raise ValueError("主口令至少 8 位（建议更长并妥善保管，忘记无法恢复）")
        v=cls(path,password); v._audit("vault.create"); v.save(); return v
    @classmethod
    def open(cls,path,password):
        if not os.path.isfile(path): raise ValueError(f"密钥库不存在: {path}（先 init 创建）")
        with open(path,encoding="utf-8") as f: blob=json.load(f)
        data=json.loads(decrypt_blob(password,blob).decode("utf-8"))
        v=cls(path,password,data); v._audit("vault.open"); return v
    def save(self):
        blob=encrypt_blob(self._password,json.dumps(self.data,ensure_ascii=False).encode())
        os.makedirs(os.path.dirname(os.path.abspath(self.path)),exist_ok=True)
        tmp=self.path+".tmp"
        with open(tmp,"w",encoding="utf-8") as f: json.dump(blob,f,ensure_ascii=False,indent=2)
        os.replace(tmp,self.path)
        try: os.chmod(self.path,0o600)
        except OSError: pass
        return self.path
    def change_password(self,new_password):
        if len(new_password or "")<8: raise ValueError("新主口令至少 8 位")
        self._password=new_password; self._audit("vault.change_password"); self.save()
    # ---- 审计（永不记录密钥值）----
    def _audit(self,action,project=None,env=None,key=None,detail=""):
        self.data.setdefault("audit",[]).append(
            {"ts":int(time.time()),"action":action,"project":project,"env":env,"key":key,"detail":detail})
    def audit_log(self,action=None,project=None,limit=None):
        out=[e for e in self.data.get("audit",[])
             if (not action or e["action"]==action) and (not project or e["project"]==project)]
        return out[-limit:] if limit else out
    def export_audit(self,path,fmt=None):
        fmt=(fmt or os.path.splitext(path)[1].lstrip(".") or "csv").lower()
        rows=self.audit_log()
        if fmt=="json":
            with open(path,"w",encoding="utf-8") as f: json.dump(rows,f,ensure_ascii=False,indent=2)
        elif fmt=="csv":
            with open(path,"w",encoding="utf-8",newline="") as f:
                w=csv.writer(f); w.writerow(["ts","action","project","env","key","detail"])
                for e in rows: w.writerow([e["ts"],e["action"],e["project"] or "",e["env"] or "",e["key"] or "",e["detail"]])
        else: raise ValueError(f"不支持的审计导出格式: {fmt}（csv/json）")
        return {"path":path,"format":fmt,"count":len(rows)}
    # ---- 项目/环境 ----
    def _check_name(self,name,what):
        if not NAME_RE.match((name or "").strip()): raise ValueError(f"{what}名不合法: {name!r}")
        return name.strip()
    def add_project(self,name,envs=("dev","staging","prod")):
        name=self._check_name(name,"项目")
        if name in self.data["projects"]: raise ValueError(f"项目已存在: {name}")
        self.data["projects"][name]={"envs":{e:{"secrets":{}} for e in envs},"created_at":int(time.time())}
        self._audit("project.add",project=name); return name
    def add_env(self,project,env):
        proj=self._project(project); env=self._check_name(env,"环境")
        if env in proj["envs"]: raise ValueError(f"环境已存在: {project}/{env}")
        proj["envs"][env]={"secrets":{}}; self._audit("env.add",project,env); return env
    def list_projects(self):
        return [{"name":name,"envs":sorted(p["envs"]),
                 "secret_count":sum(len(e["secrets"]) for e in p["envs"].values())}
                for name,p in sorted(self.data["projects"].items())]
    def _project(self,name):
        if name not in self.data["projects"]: raise ValueError(f"项目不存在: {name}（先 project-add）")
        return self.data["projects"][name]
    def _env(self,project,env):
        proj=self._project(project)
        if env not in proj["envs"]:
            raise ValueError(f"环境不存在: {project}/{env}（现有: {sorted(proj['envs'])}）")
        return proj["envs"][env]
    # ---- 密钥增删改查 ----
    def set_secret(self,project,env,key,value,comment=""):
        if not KEY_RE.match(key or ""): raise ValueError(f"密钥名不合法: {key!r}（字母/下划线开头）")
        if value is None or str(value)=="": raise ValueError("密钥值不能为空")
        secrets=self._env(project,env)["secrets"]; now=int(time.time())
        if key in secrets:
            rec=secrets[key]
            rec["versions"].append({"value":rec["value"],"ts":rec["updated_at"],"note":"被新值覆盖前自动留档"})
            rec.update({"value":str(value),"comment":comment or rec["comment"],"updated_at":now})
            action="secret.update"
        else:
            rec={"value":str(value),"comment":comment,"created_at":now,"updated_at":now,"versions":[]}
            secrets[key]=rec; action="secret.create"
        self._audit(action,project,env,key)
        return {"project":project,"env":env,"key":key,"masked":mask(value),
                "warnings":check_value_strength(value),"version_count":len(rec["versions"])+1}
    def get_secret(self,project,env,key,resolve_refs=True):
        secrets=self._env(project,env)["secrets"]
        if key not in secrets: raise ValueError(f"密钥不存在: {project}/{env}/{key}")
        self._audit("secret.read",project,env,key)
        value=secrets[key]["value"]
        return self._resolve(project,env,value,set()) if resolve_refs else value
    def _resolve(self,project,env,value,seen):
        """引用插值：${KEY} 同环境、${env.KEY} 跨环境（学 Infisical 引用语法自写）。循环引用报错。"""
        def repl(m):
            ref=m.group(1)
            if "." in ref: ref_env,ref_key=ref.split(".",1)
            else: ref_env,ref_key=env,ref
            marker=(ref_env,ref_key)
            if marker in seen: raise ValueError(f"密钥引用循环: {ref}")
            secrets=self._env(project,ref_env)["secrets"]
            if ref_key not in secrets: raise ValueError(f"引用的密钥不存在: {project}/{ref_env}/{ref_key}")
            return self._resolve(project,ref_env,secrets[ref_key]["value"],seen|{marker})
        return re.sub(r"\$\{([A-Za-z_][\w.-]*)\}",repl,value)
    def list_secrets(self,project,env,show_values=False):
        secrets=self._env(project,env)["secrets"]
        self._audit("secret.list",project,env)
        return [{"key":k,"value":v["value"] if show_values else mask(v["value"]),
                 "comment":v["comment"],"updated_at":v["updated_at"],
                 "versions":len(v["versions"])+1,
                 "age_days":round((time.time()-v["updated_at"])/86400,1)}
                for k,v in sorted(secrets.items())]
    def delete_secret(self,project,env,key,confirm=False):
        secrets=self._env(project,env)["secrets"]
        if key not in secrets: raise ValueError(f"密钥不存在: {project}/{env}/{key}")
        if not confirm: raise ValueError("删除需 confirm=True 确认（版本历史也会一并删除）")
        del secrets[key]; self._audit("secret.delete",project,env,key); return key
    def history(self,project,env,key,show_values=False):
        secrets=self._env(project,env)["secrets"]
        if key not in secrets: raise ValueError(f"密钥不存在: {project}/{env}/{key}")
        rec=secrets[key]
        out=[{"version":i+1,"value":v["value"] if show_values else mask(v["value"]),
              "ts":v["ts"],"note":v["note"]} for i,v in enumerate(rec["versions"])]
        out.append({"version":len(rec["versions"])+1,
                    "value":rec["value"] if show_values else mask(rec["value"]),
                    "ts":rec["updated_at"],"note":"当前版本"})
        return out
    def rollback(self,project,env,key,version):
        """回滚到历史版本（当前值先留档，回滚本身也可再回滚）。version 从 1 起。"""
        secrets=self._env(project,env)["secrets"]
        if key not in secrets: raise ValueError(f"密钥不存在: {project}/{env}/{key}")
        rec=secrets[key]
        if not 1<=version<=len(rec["versions"]):
            raise ValueError(f"版本 {version} 不存在（可回滚 1–{len(rec['versions'])}，当前是第 {len(rec['versions'])+1} 版）")
        target=rec["versions"][version-1]["value"]
        return self.set_secret(project,env,key,target,comment=rec["comment"])
    def search(self,query):
        """按密钥名/注释搜索（不搜值，避免值出现在结果里）。"""
        out=[]
        for pname,proj in self.data["projects"].items():
            for ename,env in proj["envs"].items():
                for k,v in env["secrets"].items():
                    if query.lower() in k.lower() or query.lower() in v["comment"].lower():
                        out.append({"project":pname,"env":ename,"key":k,"masked":mask(v["value"])})
        return sorted(out,key=lambda x:(x["project"],x["env"],x["key"]))
    def diff_envs(self,project,env_a,env_b):
        a=self._env(project,env_a)["secrets"]; b=self._env(project,env_b)["secrets"]
        return {"only_in_a":sorted(set(a)-set(b)),"only_in_b":sorted(set(b)-set(a)),
                "different_value":sorted(k for k in set(a)&set(b) if a[k]["value"]!=b[k]["value"]),
                "same":sorted(k for k in set(a)&set(b) if a[k]["value"]==b[k]["value"])}
    def copy_secret(self,project,src_env,dst_env,key,overwrite=False):
        value=self.get_secret(project,src_env,key,resolve_refs=False)
        dst=self._env(project,dst_env)["secrets"]
        if key in dst and not overwrite: raise ValueError(f"目标环境已有 {key}（overwrite=True 可覆盖）")
        return self.set_secret(project,dst_env,key,value)
    def rotation_report(self,max_age_days=90):
        """超过 max_age_days 未更新的密钥清单（只报名字与天数，不报值）。"""
        now=time.time(); out=[]
        for pname,proj in self.data["projects"].items():
            for ename,env in proj["envs"].items():
                for k,v in env["secrets"].items():
                    age=(now-v["updated_at"])/86400
                    if age>max_age_days:
                        out.append({"project":pname,"env":ename,"key":k,"age_days":round(age,1)})
        return sorted(out,key=lambda x:-x["age_days"])
    # ---- .env 导入导出 ----
    def import_env(self,project,env,content,overwrite=False):
        rows,errors=parse_env(content); added,skipped=[],[]
        secrets=self._env(project,env)["secrets"]
        for k,v in rows.items():
            if k in secrets and not overwrite: skipped.append(k); continue
            self.set_secret(project,env,k,v); added.append(k)
        self._audit("env.import",project,env,detail=f"added={len(added)} skipped={len(skipped)} errors={len(errors)}")
        return {"added":added,"skipped_existing":skipped,"errors":errors}
    def export_env(self,project,env,masked=False,resolve_refs=True):
        secrets=self._env(project,env)["secrets"]
        self._audit("env.export",project,env,detail="masked" if masked else "plaintext")
        lines=[f"# {project}/{env} 由小狗密钥库导出（{'掩码' if masked else '明文，妥善保管'}）"]
        for k in sorted(secrets):
            value=mask(secrets[k]["value"]) if masked else (
                self._resolve(project,env,secrets[k]["value"],set()) if resolve_refs else secrets[k]["value"])
            lines.append(f"{k}={_env_quote(value)}")
        return "\n".join(lines)+"\n"

def _env_quote(value):
    if re.search(r"[\s#\"'\\$]",value):
        return '"'+value.replace("\\","\\\\").replace('"','\\"').replace("\n","\\n")+'"'
    return value
def parse_env(content):
    """.env 解析：KEY=VALUE、export 前缀、单/双引号、# 注释。返回 (dict, errors)。"""
    rows={}; errors=[]
    for n,raw in enumerate(content.splitlines(),1):
        line=raw.strip()
        if not line or line.startswith("#"): continue
        if line.startswith("export "): line=line[7:].strip()
        if "=" not in line:
            errors.append({"line":n,"error":"无 = 号","text":raw[:60]}); continue
        key,value=line.split("=",1); key=key.strip(); value=value.strip()
        if not KEY_RE.match(key):
            errors.append({"line":n,"error":f"键名不合法: {key}"}); continue
        if len(value)>=2 and value[0]=='"' and value[-1]=='"':
            value=value[1:-1].replace("\\n","\n").replace('\\"','"').replace("\\\\","\\")
        elif len(value)>=2 and value[0]=="'" and value[-1]=="'":
            value=value[1:-1]
        else:
            value=re.split(r"\s+#",value)[0].strip()
        rows[key]=value
    return rows,errors
