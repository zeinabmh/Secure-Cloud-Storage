"use client";

import { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";
import Image from "next/image";
import { useRequireUnlockedSession } from "@/lib/auth/useRequireUnlockedSession";
import { useSafeMode } from "@/lib/auth/useSafeMode";
import { logout } from "@/lib/auth/logout";
import { getSession } from "@/lib/crypto/keystore";
import { pinKind, pinnedEmail } from "@/lib/crypto/contacts";
import { caEnabled } from "@/lib/crypto/certificate";
import { deleteFile, downloadBlocked, IntegrityError, revokeLabels, errorText, listName, signerStatus, listFiles, openFile, revoke, share, upload, type Item, type Progress } from "@/lib/files/client";
import ShareDialog from "@/components/ShareDialog";
import FileTable, { type Row } from "./FileTable";
import UploadProgress from "./UploadProgress";
import ManageAccessDialog from "./ManageAccessDialog";
import ConfirmDeleteDialog from "./ConfirmDeleteDialog";

type Entry=Row & {item:Item;labels?:Map<string,string>};
const button="cursor-pointer rounded-lg border border-border px-3 py-2 text-sm font-medium hover:bg-surface disabled:opacity-50 disabled:cursor-wait";
function save(blob:Blob,name:string) {
  const url=URL.createObjectURL(blob);
  const a=document.createElement("a");
  a.href=url;
  a.download=name;
  a.click();
  setTimeout(()=>URL.revokeObjectURL(url),30000);
}

export default function FilesPage() {
  useRequireUnlockedSession();
  const router=useRouter();
  const safeMode=useSafeMode();
  const input=useRef<HTMLInputElement>(null);
  const epoch=useRef(0);
  const [rows,setRows]=useState<Entry[]>([]);
  const [busy,setBusy]=useState(true);
  const [message,setMessage]=useState("Checking files…");
  const [sharing,setSharing]=useState<Item|null>(null);
  const [deleting,setDeleting]=useState<{item:Item;name:string|null}|null>(null);
  const [managing,setManaging]=useState<string|null>(null);
  const [progress,setProgress]=useState<Progress|null>(null);
  const cancel=useRef<AbortController|null>(null);

  async function refresh(success="") {
    const run=++epoch.current;
    try {
      const me=getSession();
      const items=await listFiles();
      if(run!==epoch.current) return;
      const entries=items.map((item):Entry=>({id:item.fileId,item,name:"Encrypted file",
        owner:item.ownerId===me.userId?"You":pinnedEmail(item.ownerId) ?? "Unknown signer",size:item.size,
        changed:item.changedAt,status:"Checking"}));
      setRows(entries);
      for(const row of entries) {
        if(run!==epoch.current) return;
        let labels:Map<string,string>|undefined;
        let name="Encrypted file", status:Row["status"]="Blocked", contact:Row["contact"]=null;
        try {
          const trust=await signerStatus(row.item);
          if(trust==="trusted") contact=pinKind(row.item.ownerId);
          if(trust==="uncertified") status="Not certified";
          if(trust==="trusted" && downloadBlocked(me.userId,row.item)) status="Blocked";
          else if(trust==="trusted" && !row.item.hashes) status="Download to verify";
          else if(trust==="trusted" && row.item.hashes) {
            name=await listName(row.item);
            if(row.item.ownerId===me.userId) labels=await revokeLabels(row.item);
            status="Signature valid";
          }
        } catch(error) { status=error instanceof IntegrityError?"Blocked":"Unavailable"; }
        if(run!==epoch.current) return;
        // The first check pins a new owner, so their email is only known now.
        const owner=row.item.ownerId===me.userId?"You":pinnedEmail(row.item.ownerId) ?? "Unknown signer";
        setRows(old=>old.map(r=>r.id===row.id?{...r,name,status,labels,owner,contact}:r));
      }
      setMessage(success);
    } catch(error) {
      if(run===epoch.current) {setRows([]);setMessage(errorText(error));}
    } finally {if(run===epoch.current) setBusy(false);}
  }
  useEffect(()=>{
    const generation=epoch;
    const timer=setTimeout(()=>void refresh(),0);
    return ()=>{clearTimeout(timer);generation.current++;};
  },[]);

  async function act(label:string,work:()=>Promise<void>,success:string,row?:Entry) {
    setBusy(true);setMessage(label);
    try {
      await work();
      if(row) setMessage(success);
      else await refresh(success);
      return true;
    } catch(error) {
      if(row && error instanceof IntegrityError) setRows(old=>old.map(r=>r.id===row.id?{...r,status:"Blocked",name:"Encrypted file"}:r));
      setMessage(errorText(error));
      return false;
    } finally {setBusy(false);}
  }

  async function uploadFile(file:File) {
    cancel.current=new AbortController();
    try {
      await upload(file,setProgress,cancel.current.signal);
      // Leave "Done" up briefly, unless another upload has started by then.
      setTimeout(()=>setProgress(p=>p?.step==="done"?null:p),2000);
    } catch(error) {setProgress(null);throw error;}
  }

  // Looked up again after every refresh: a second revoke needs the new version.
  const managed=rows.find(r=>r.id===managing);
  return <main className="mx-auto min-h-screen max-w-7xl px-5 py-8 sm:px-12">
    <header className="flex flex-wrap items-center justify-between gap-5 border-b border-divider pb-6">
      <Link href="/files" className="flex items-center gap-2 font-bold tracking-tight"><Image src="/favicon.ico" unoptimized alt="Secure Cloud Storage" width={28} height={28} className="rounded-md"/>Secure Cloud Storage</Link>
      <nav className="flex items-center gap-5 text-sm">
        {caEnabled() && <Link href="/settings/security">Security</Link>}<Link href="/settings/password">Password</Link>
        <button className={button} onClick={()=>{epoch.current++;setRows([]);void logout(router);}}>Sign out</button>
      </nav>
    </header>
    <div className="mt-14 mb-4 flex flex-wrap items-center justify-between gap-4">
      <div><h1 className="text-4xl font-bold tracking-tight">Files</h1>
        <p className="mt-2 text-sm text-text-muted">Encrypted on your device before upload.</p></div>
      <div className="flex gap-3">
        <button className={button} disabled={busy} onClick={()=>{setBusy(true);void refresh();}}>Refresh</button>
        <input ref={input} hidden type="file" onChange={e=>{
          const f=e.target.files?.[0];e.target.value="";
          if(f) void act("Encrypting and uploading…",()=>uploadFile(f),"Upload complete.");
        }}/>
        <button className="cursor-pointer rounded-lg bg-accent px-5 py-3 font-semibold text-white hover:brightness-110 disabled:opacity-50"
          disabled={busy || safeMode} onClick={()=>input.current?.click()}>＋ Upload file</button>
      </div>
    </div>
    {progress ? <UploadProgress progress={progress} onCancel={()=>cancel.current?.abort()}/>
      : <p role="status" className="min-h-8 text-sm text-text-muted">{message}</p>}
    <FileTable rows={rows} actions={r=>{
      const row=r as Entry;
      const item=row.item;
      const signed=row.status==="Signature valid" || row.status==="Verified";
      const canDownload=signed || row.status==="Download to verify";
      const mine=row.owner==="You";
      if(!canDownload && !mine) return <span aria-label="Unavailable">—</span>;
      return <div className="flex flex-wrap gap-2 py-3">
        {canDownload && <button className={button} disabled={busy} onClick={()=>void act("Verifying download…",async()=>{
          const {blob,filename}=await openFile(item);
          const labels=item.ownerId===getSession().userId?await revokeLabels(item):undefined;
          save(blob,filename);
          setRows(old=>old.map(r=>r.id===row.id?{...r,labels,name:filename,status:"Verified"}:r));
        },"Download ready.",row)}>Download</button>}
        {signed && !!item.members.length && <button className={button} disabled={busy || safeMode} onClick={()=>setSharing(item)}>Share</button>}
        {signed && row.labels && <button className={button} disabled={busy || safeMode} onClick={()=>setManaging(row.id)}>Manage access</button>}
        {mine && <button className={button+" text-blocked"} disabled={busy || safeMode} onClick={()=>setDeleting({item,name:signed?row.name:null})}>Delete</button>}
      </div>;
    }}/>
    {!busy && !rows.length && !message && <div className="py-20 text-center">
      <h2 className="text-xl font-semibold">No files yet</h2><p className="mt-2 text-text-muted">Upload a file or ask someone to share one with you.</p>
    </div>}
    {sharing && <ShareDialog onClose={()=>setSharing(null)} onConfirm={recipient=>{
      setSharing(null);void act("Sharing…",()=>share(sharing,recipient),"Access granted.");
    }}/>}
    {deleting && <ConfirmDeleteDialog name={deleting.name} onAnswer={confirmed=>{
      setDeleting(null);
      if(confirmed) void act("Deleting…",()=>deleteFile(deleting.item),"File deleted.");
    }}/>}
    {managed && <ManageAccessDialog people={managed.labels??new Map<string,string>()} busy={busy} message={message}
      onClose={()=>setManaging(null)}
      onRevoke={async(userId,confirm)=>{
        let gone:string[]=[];
        await act("Creating a new encrypted version…",async()=>{gone=await revoke(managed.item,userId,confirm);},"Access removed.");
        return gone;
      }}/>}
  </main>;
}
