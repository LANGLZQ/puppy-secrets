import json, os, sys, tempfile, unittest
sys.path.insert(0,os.path.join(os.path.dirname(__file__),".."))
from secretscore import core
PW="correct-horse-battery"
class T(unittest.TestCase):
    def _vault(self,d):
        v=core.Vault.create(os.path.join(d,"vault.json"),PW)
        v.add_project("myapp"); v.save(); return v
    def test_create_open_roundtrip_and_ciphertext(self):
        with tempfile.TemporaryDirectory() as d:
            v=self._vault(d); v.set_secret("myapp","prod","API_KEY","sk-live-1234567890"); v.save()
            with open(os.path.join(d,"vault.json"),encoding="utf-8") as f: raw=f.read()
            self.assertNotIn("sk-live-1234567890",raw)  # 落盘只有密文
            self.assertNotIn("API_KEY",raw)
            v2=core.Vault.open(os.path.join(d,"vault.json"),PW)
            self.assertEqual(v2.get_secret("myapp","prod","API_KEY"),"sk-live-1234567890")
    def test_wrong_password_and_tamper_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            v=self._vault(d); v.set_secret("myapp","dev","K","value-123456"); v.save()
            self.assertRaises(ValueError,lambda:core.Vault.open(os.path.join(d,"vault.json"),"wrong-password"))
            p=os.path.join(d,"vault.json")
            with open(p,encoding="utf-8") as f: blob=json.load(f)
            blob["ciphertext"]=blob["ciphertext"][:-4]+"AAAA"
            with open(p,"w",encoding="utf-8") as f: json.dump(blob,f)
            self.assertRaises(ValueError,lambda:core.Vault.open(p,PW))
    def test_short_password_and_overwrite_guard(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertRaises(ValueError,lambda:core.Vault.create(os.path.join(d,"v.json"),"short"))
            self._vault(d)
            self.assertRaises(ValueError,lambda:core.Vault.create(os.path.join(d,"vault.json"),PW))
    def test_crud_mask_history_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            v=self._vault(d)
            v.set_secret("myapp","dev","TOKEN","first-value-111")
            r=v.set_secret("myapp","dev","TOKEN","second-value-222")
            self.assertEqual(r["version_count"],2); self.assertNotIn("second",r["masked"])
            hist=v.history("myapp","dev","TOKEN")
            self.assertEqual(len(hist),2); self.assertNotIn("first",hist[0]["value"])
            v.rollback("myapp","dev","TOKEN",1)
            self.assertEqual(v.get_secret("myapp","dev","TOKEN"),"first-value-111")
            self.assertRaises(ValueError,lambda:v.rollback("myapp","dev","TOKEN",99))
            self.assertRaises(ValueError,lambda:v.delete_secret("myapp","dev","TOKEN"))
            v.delete_secret("myapp","dev","TOKEN",confirm=True)
            self.assertRaises(ValueError,lambda:v.get_secret("myapp","dev","TOKEN"))
    def test_env_isolation_diff_copy(self):
        with tempfile.TemporaryDirectory() as d:
            v=self._vault(d)
            v.set_secret("myapp","dev","DB_URL","postgres://dev-host/db")
            v.set_secret("myapp","prod","DB_URL","postgres://prod-host/db")
            v.set_secret("myapp","dev","DEBUG","true-value")
            diff=v.diff_envs("myapp","dev","prod")
            self.assertEqual(diff["only_in_a"],["DEBUG"]); self.assertEqual(diff["different_value"],["DB_URL"])
            v.copy_secret("myapp","dev","staging","DB_URL")
            self.assertEqual(v.get_secret("myapp","staging","DB_URL"),"postgres://dev-host/db")
            self.assertRaises(ValueError,lambda:v.copy_secret("myapp","dev","staging","DB_URL"))
    def test_reference_interpolation_and_cycle(self):
        with tempfile.TemporaryDirectory() as d:
            v=self._vault(d)
            v.set_secret("myapp","prod","HOST","db.example.com")
            v.set_secret("myapp","prod","URL","postgres://${HOST}/app")
            v.set_secret("myapp","dev","URL","postgres://${prod.HOST}/app")
            self.assertEqual(v.get_secret("myapp","prod","URL"),"postgres://db.example.com/app")
            self.assertEqual(v.get_secret("myapp","dev","URL"),"postgres://db.example.com/app")
            v.set_secret("myapp","dev","A","${B}"); v.set_secret("myapp","dev","B","${A}")
            self.assertRaises(ValueError,lambda:v.get_secret("myapp","dev","A"))
            v.set_secret("myapp","dev","C","${MISSING}")
            self.assertRaises(ValueError,lambda:v.get_secret("myapp","dev","C"))
    def test_env_import_export_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            v=self._vault(d)
            content='# comment\nexport A=1\nB="hello world"\nC=\'single\'\nBAD LINE\nD=val # inline\n'
            r=v.import_env("myapp","dev",content)
            self.assertEqual(sorted(r["added"]),["A","B","C","D"]); self.assertEqual(len(r["errors"]),1)
            r2=v.import_env("myapp","dev","A=2\n")
            self.assertEqual(r2["skipped_existing"],["A"])
            text=v.export_env("myapp","dev")
            rows,err=core.parse_env(text)
            self.assertEqual(rows["B"],"hello world"); self.assertEqual(err,[])
            masked=v.export_env("myapp","dev",masked=True)
            self.assertNotIn("hello world",masked)
    def test_parse_env_quotes_and_errors(self):
        rows,err=core.parse_env('A="a\\nb"\n1BAD=x\nB=\n')
        self.assertEqual(rows["A"],"a\nb"); self.assertEqual(len(err),1)
    def test_audit_never_contains_values(self):
        with tempfile.TemporaryDirectory() as d:
            v=self._vault(d)
            v.set_secret("myapp","prod","API_KEY","sk-super-secret-value")
            v.get_secret("myapp","prod","API_KEY"); v.list_secrets("myapp","prod"); v.save()
            audit_text=json.dumps(v.audit_log())
            self.assertNotIn("sk-super-secret-value",audit_text)
            actions=[e["action"] for e in v.audit_log()]
            self.assertIn("secret.create",actions); self.assertIn("secret.read",actions)
            out=os.path.join(d,"audit.csv"); r=v.export_audit(out)
            with open(out,encoding="utf-8") as f: self.assertNotIn("sk-super",f.read())
            self.assertGreater(r["count"],0)
    def test_search_and_rotation_and_strength(self):
        with tempfile.TemporaryDirectory() as d:
            v=self._vault(d)
            r=v.set_secret("myapp","dev","WEAK","password",comment="测试用")
            self.assertTrue(r["warnings"])
            v.set_secret("myapp","dev","STRONG_KEY","a-long-random-value-xyz")
            found=v.search("strong"); self.assertEqual(len(found),1)
            self.assertNotIn("a-long",found[0]["masked"])
            self.assertEqual(v.rotation_report(max_age_days=-1)[0]["key"] in ("WEAK","STRONG_KEY"),True)
            self.assertEqual(v.rotation_report(max_age_days=3650),[])
    def test_change_password(self):
        with tempfile.TemporaryDirectory() as d:
            v=self._vault(d); v.set_secret("myapp","dev","K","value-123456"); v.save()
            v.change_password("new-long-password")
            self.assertRaises(ValueError,lambda:core.Vault.open(os.path.join(d,"vault.json"),PW))
            v2=core.Vault.open(os.path.join(d,"vault.json"),"new-long-password")
            self.assertEqual(v2.get_secret("myapp","dev","K"),"value-123456")
    def test_mask_and_backend_label(self):
        self.assertNotIn("secretvalue",core.mask("secretvalue123"))
        self.assertTrue(core.crypto_backend())
        blob=core.encrypt_blob(PW,b"hello vault")
        self.assertEqual(core.decrypt_blob(PW,blob),b"hello vault")
        self.assertRaises(ValueError,lambda:core.decrypt_blob("wrong-password",blob))
    def test_validation(self):
        with tempfile.TemporaryDirectory() as d:
            v=self._vault(d)
            self.assertRaises(ValueError,lambda:v.set_secret("myapp","dev","1BAD","x-value"))
            self.assertRaises(ValueError,lambda:v.set_secret("myapp","dev","OK",""))
            self.assertRaises(ValueError,lambda:v.set_secret("nope","dev","OK","x-value"))
            self.assertRaises(ValueError,lambda:v.set_secret("myapp","noenv","OK","x-value"))
            self.assertRaises(ValueError,lambda:v.add_project("myapp"))
            v.add_env("myapp","qa"); self.assertIn("qa",v.list_projects()[0]["envs"])
    def test_version(self):
        from secretscore import __version__; self.assertEqual(__version__,"1.0.0")
        from secretscore.cli import main
        with self.assertRaises(SystemExit) as cm: main(["--version"])
        self.assertEqual(cm.exception.code,0)
if __name__=="__main__": unittest.main()
