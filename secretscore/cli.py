import argparse, getpass, json, os, sys
from . import core, __version__
def _password(args,confirm=False):
    pw=os.environ.get("PUPPY_SECRETS_PASSWORD") or getattr(args,"password",None)
    if pw: return pw
    pw=getpass.getpass("主口令: ")
    if confirm and pw!=getpass.getpass("再输一次主口令: "):
        raise ValueError("两次主口令不一致")
    return pw
def _open(args):
    return core.Vault.open(args.vault,_password(args))
def _print(obj): print(json.dumps(obj,ensure_ascii=False,indent=2))
def main(argv=None):
    ap=argparse.ArgumentParser(prog="puppy-secrets",description="小狗密钥库（本地加密）")
    ap.add_argument("--version","-V",action="version",version=f"puppy-secrets {__version__}")
    ap.add_argument("--vault",default="vault.json",help="密钥库文件（默认 vault.json）")
    ap.add_argument("--password",help="主口令（不建议写命令行，会进 shell 历史；优先环境变量 PUPPY_SECRETS_PASSWORD 或交互输入）")
    sub=ap.add_subparsers(dest="cmd",required=True)
    sub.add_parser("init",help="创建密钥库")
    sub.add_parser("backend",help="显示当前加密后端")
    p=sub.add_parser("project-add"); p.add_argument("name"); p.add_argument("--envs",default="dev,staging,prod")
    sub.add_parser("projects")
    p=sub.add_parser("env-add"); p.add_argument("project"); p.add_argument("env")
    p=sub.add_parser("set",help="设置密钥（值用 --value 或 --from-env，避免明文进 shell 历史）")
    p.add_argument("project"); p.add_argument("env"); p.add_argument("key")
    p.add_argument("--value"); p.add_argument("--from-env",help="从环境变量读取值"); p.add_argument("--comment",default="")
    p=sub.add_parser("get",help="读取密钥（默认掩码，--show 才明文）")
    p.add_argument("project"); p.add_argument("env"); p.add_argument("key"); p.add_argument("--show",action="store_true")
    p=sub.add_parser("list"); p.add_argument("project"); p.add_argument("env"); p.add_argument("--show",action="store_true")
    p=sub.add_parser("delete"); p.add_argument("project"); p.add_argument("env"); p.add_argument("key")
    p.add_argument("--confirm",action="store_true")
    p=sub.add_parser("history"); p.add_argument("project"); p.add_argument("env"); p.add_argument("key")
    p.add_argument("--show",action="store_true")
    p=sub.add_parser("rollback"); p.add_argument("project"); p.add_argument("env"); p.add_argument("key")
    p.add_argument("version",type=int)
    p=sub.add_parser("search"); p.add_argument("query")
    p=sub.add_parser("diff"); p.add_argument("project"); p.add_argument("env_a"); p.add_argument("env_b")
    p=sub.add_parser("copy"); p.add_argument("project"); p.add_argument("src_env"); p.add_argument("dst_env")
    p.add_argument("key"); p.add_argument("--overwrite",action="store_true")
    p=sub.add_parser("import-env"); p.add_argument("project"); p.add_argument("env"); p.add_argument("file")
    p.add_argument("--overwrite",action="store_true")
    p=sub.add_parser("export-env"); p.add_argument("project"); p.add_argument("env")
    p.add_argument("-o","--out"); p.add_argument("--masked",action="store_true")
    p=sub.add_parser("audit"); p.add_argument("--action"); p.add_argument("--project")
    p.add_argument("--limit",type=int); p.add_argument("--export",help="导出 .csv/.json")
    p=sub.add_parser("rotation"); p.add_argument("--max-age-days",type=int,default=90)
    sub.add_parser("change-password")
    a=ap.parse_args(argv)
    try:
        if a.cmd=="backend":
            print(core.crypto_backend()); return 0
        if a.cmd=="init":
            core.Vault.create(a.vault,_password(a,confirm=True))
            print(f"密钥库已创建: {a.vault}（加密: {core.crypto_backend()}）。主口令忘记无法恢复，请妥善保管。")
            return 0
        v=_open(a)
        if a.cmd=="project-add":
            v.add_project(a.name,[e.strip() for e in a.envs.split(",") if e.strip()]); print("项目已创建",a.name)
        elif a.cmd=="projects": _print(v.list_projects())
        elif a.cmd=="env-add": v.add_env(a.project,a.env); print("环境已创建",a.project,a.env)
        elif a.cmd=="set":
            value=a.value if a.value is not None else os.environ.get(a.from_env or "","")
            if not value: raise ValueError("未提供值：用 --value 或 --from-env 环境变量名")
            _print(v.set_secret(a.project,a.env,a.key,value,a.comment))
        elif a.cmd=="get":
            value=v.get_secret(a.project,a.env,a.key)
            print(value if a.show else core.mask(value))
            if not a.show: print("（掩码显示；--show 看明文）",file=sys.stderr)
        elif a.cmd=="list": _print(v.list_secrets(a.project,a.env,show_values=a.show))
        elif a.cmd=="delete": v.delete_secret(a.project,a.env,a.key,confirm=a.confirm); print("已删除",a.key)
        elif a.cmd=="history": _print(v.history(a.project,a.env,a.key,show_values=a.show))
        elif a.cmd=="rollback": _print(v.rollback(a.project,a.env,a.key,a.version))
        elif a.cmd=="search": _print(v.search(a.query))
        elif a.cmd=="diff": _print(v.diff_envs(a.project,a.env_a,a.env_b))
        elif a.cmd=="copy": _print(v.copy_secret(a.project,a.src_env,a.dst_env,a.key,a.overwrite))
        elif a.cmd=="import-env":
            with open(a.file,encoding="utf-8") as f: content=f.read()
            _print(v.import_env(a.project,a.env,content,overwrite=a.overwrite))
        elif a.cmd=="export-env":
            text=v.export_env(a.project,a.env,masked=a.masked)
            if a.out:
                with open(a.out,"w",encoding="utf-8") as f: f.write(text)
                try: os.chmod(a.out,0o600)
                except OSError: pass
                print("已导出",a.out,"（明文文件，妥善保管）" if not a.masked else "（掩码）")
            else: print(text)
        elif a.cmd=="audit":
            if a.export: _print(v.export_audit(a.export))
            else: _print(v.audit_log(action=a.action,project=a.project,limit=a.limit))
        elif a.cmd=="rotation": _print(v.rotation_report(a.max_age_days))
        elif a.cmd=="change-password":
            new=os.environ.get("PUPPY_SECRETS_NEW_PASSWORD") or getpass.getpass("新主口令: ")
            v.change_password(new); print("主口令已更换"); return 0
        v.save()
    except Exception as e: print("错误:",e,file=sys.stderr); return 1
    return 0
