import os, tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
from . import core, __version__
BG="#f4f7fb"; ACC="#3b82f6"; FG="#1f2937"
def run():
    root=tk.Tk(); root.title(f"小狗密钥库 v{__version__}"); root.geometry("900x680"); root.configure(bg=BG)
    state={"vault":None}
    tk.Label(root,text="小狗密钥库",font=("",18,"bold"),bg=BG,fg=FG).pack(anchor="w",padx=14,pady=8)
    tk.Label(root,text=f"本地加密密钥管理（项目/环境分组、版本历史、审计）。加密后端：{core.crypto_backend()}",
             bg=BG,fg="#555",wraplength=860,justify="left").pack(anchor="w",padx=14)
    # 解锁区
    g0=tk.LabelFrame(root,text="密钥库",bg=BG,fg=FG); g0.pack(fill="x",padx=14,pady=6)
    row=tk.Frame(g0,bg=BG); row.pack(fill="x",padx=8,pady=6)
    tk.Label(row,text="文件",bg=BG,fg=FG).pack(side="left")
    vault_path=tk.Entry(row,width=36,bg="white",fg=FG)
    vault_path.insert(0,os.path.join(os.getcwd(),"vault.json")); vault_path.pack(side="left",padx=4)
    tk.Label(row,text="主口令",bg=BG,fg=FG).pack(side="left",padx=(8,2))
    password=tk.Entry(row,width=20,bg="white",fg=FG,show="•"); password.pack(side="left")
    # 选择区
    g1=tk.LabelFrame(root,text="项目 / 环境",bg=BG,fg=FG); g1.pack(fill="x",padx=14,pady=4)
    row1=tk.Frame(g1,bg=BG); row1.pack(fill="x",padx=8,pady=6)
    tk.Label(row1,text="项目",bg=BG,fg=FG).pack(side="left")
    project_box=ttk.Combobox(row1,state="readonly",width=20); project_box.pack(side="left",padx=4)
    tk.Label(row1,text="环境",bg=BG,fg=FG).pack(side="left",padx=(8,2))
    env_box=ttk.Combobox(row1,state="readonly",width=16); env_box.pack(side="left")
    show_var=tk.BooleanVar(value=False)
    tk.Checkbutton(row1,text="显示明文（慎用）",variable=show_var,bg=BG,fg=FG,
                   command=lambda: refresh()).pack(side="left",padx=12)
    # 密钥列表
    g2=tk.LabelFrame(root,text="密钥（默认掩码）",bg=BG,fg=FG); g2.pack(fill="both",expand=True,padx=14,pady=4)
    lst=tk.Listbox(g2,height=10,bg="white",fg=FG,font=("",11)); lst.pack(fill="both",expand=True,padx=8,pady=8)
    status=tk.Label(root,text="先创建或解锁密钥库",bg=BG,fg="#555"); status.pack(pady=2)
    def vault():
        if state["vault"] is None: raise ValueError("先创建或解锁密钥库")
        return state["vault"]
    def guard(fn):
        def wrap():
            try: fn()
            except Exception as e: messagebox.showwarning("提示",str(e)); status.config(text=str(e)[:90])
        return wrap
    def refresh_projects():
        v=vault(); names=[p["name"] for p in v.list_projects()]
        project_box.config(values=names)
        if names and not project_box.get(): project_box.current(0)
        refresh_envs()
    def refresh_envs(*_):
        v=state["vault"]
        if v is None or not project_box.get(): return
        envs=next(p["envs"] for p in v.list_projects() if p["name"]==project_box.get())
        env_box.config(values=envs)
        if envs and env_box.get() not in envs: env_box.current(0)
        refresh()
    def refresh():
        lst.delete(0,"end")
        v=state["vault"]
        if v is None or not project_box.get() or not env_box.get():
            lst.insert("end","（解锁并选择项目/环境后显示）"); return
        for s in v.list_secrets(project_box.get(),env_box.get(),show_values=show_var.get()):
            lst.insert("end",f"{s['key']} = {s['value']}   v{s['versions']}  {s['comment']}")
        if lst.size()==0: lst.insert("end","（该环境暂无密钥）")
    project_box.bind("<<ComboboxSelected>>",refresh_envs)
    env_box.bind("<<ComboboxSelected>>",lambda e: refresh())
    @guard
    def create():
        state["vault"]=core.Vault.create(vault_path.get().strip(),password.get())
        status.config(text="密钥库已创建并解锁。主口令忘记无法恢复。"); refresh_projects()
    @guard
    def unlock():
        state["vault"]=core.Vault.open(vault_path.get().strip(),password.get())
        status.config(text="已解锁"); refresh_projects()
    @guard
    def add_project():
        name=simpledialog.askstring("新项目","项目名：")
        if not name: return
        vault().add_project(name); vault().save(); project_box.set(name); refresh_projects()
    @guard
    def add_secret():
        key=simpledialog.askstring("密钥名","如 OPENAI_API_KEY：")
        if not key: return
        value=simpledialog.askstring("密钥值","输入值（不会显示在列表明文里，除非勾选显示）：",show="•")
        if value is None: return
        r=vault().set_secret(project_box.get(),env_box.get(),key,value); vault().save(); refresh()
        status.config(text=f"已保存 {key}（{r['masked']}）"+("；警告: "+",".join(r["warnings"]) if r["warnings"] else ""))
    @guard
    def delete_secret():
        sel=lst.curselection()
        if not sel: raise ValueError("先选中一条密钥")
        key=lst.get(sel[0]).split(" = ")[0]
        if not messagebox.askyesno("确认删除",f"删除 {key}？版本历史也会删除。"): return
        vault().delete_secret(project_box.get(),env_box.get(),key,confirm=True); vault().save(); refresh()
    @guard
    def import_env():
        path=filedialog.askopenfilename(filetypes=[(".env","*.env .env.*"),("全部","*.*")])
        if not path: return
        with open(path,encoding="utf-8") as f: content=f.read()
        r=vault().import_env(project_box.get(),env_box.get(),content); vault().save(); refresh()
        status.config(text=f"导入 {len(r['added'])} 条，跳过已存在 {len(r['skipped_existing'])}，坏行 {len(r['errors'])}")
    @guard
    def export_env():
        path=filedialog.asksaveasfilename(defaultextension=".env",filetypes=[(".env","*.env")])
        if not path: return
        masked=not messagebox.askyesno("导出明文？","导出明文 .env？选「否」导出掩码版。明文文件请妥善保管。")
        text=vault().export_env(project_box.get(),env_box.get(),masked=masked); vault().save()
        with open(path,"w",encoding="utf-8") as f: f.write(text)
        status.config(text=f"已导出{'掩码' if masked else '明文'} .env 到 {path}")
    @guard
    def audit():
        rows=vault().audit_log(limit=50)
        lst.delete(0,"end")
        for e in rows: lst.insert("end",f"{e['ts']} {e['action']} {e['project'] or ''}/{e['env'] or ''}/{e['key'] or ''}")
        status.config(text=f"审计日志最近 {len(rows)} 条（不记录密钥值）")
    tk.Button(row,text="创建",command=create,bg=ACC,fg="white",padx=10,pady=4).pack(side="left",padx=6)
    tk.Button(row,text="解锁",command=unlock,bg=ACC,fg="white",padx=10,pady=4).pack(side="left",padx=2)
    bar=tk.Frame(root,bg=BG); bar.pack(pady=8)
    for label,fn in [("新项目",add_project),("添加/更新密钥",add_secret),("删除密钥",delete_secret),
                     ("导入 .env",import_env),("导出 .env",export_env),("审计日志",audit)]:
        tk.Button(bar,text=label,command=fn,bg=ACC,fg="white",padx=10,pady=5).pack(side="left",padx=4)
    tk.Label(root,text="无广告无会员。主口令忘记无法恢复；高敏感场景请评估加密后端说明（见 README）。",
             bg=BG,fg="#888").pack()
    refresh(); root.mainloop()
