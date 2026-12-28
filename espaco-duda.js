(() => {
  'use strict';
  const store = window.DudaStore;
  const button = document.getElementById('duda-access');
  const items = [...document.querySelectorAll('[data-passage-id]')];
  const cards = new Map();
  const storageKey = 'entre-nos-duda-e-le:rascunho-encriptado:v1';
  const backupKey = storageKey + ':backup';
  const localPreview = ['localhost','127.0.0.1','::1'].includes(location.hostname);
  let session=null, comments=[], envelope=null, published=null, busy=false, generation=0;
  let expiryTimer, draftSaved=false, localOnly=false, draftBase=null, preserveDraftOnSave=false;
  const make=(tag,cls,content)=>{const el=document.createElement(tag);if(cls)el.className=cls;if(content!==undefined)el.textContent=content;return el};
  const action=(label,fn,primary=false)=>{const b=make('button',primary?'duda-primary':'',label);b.type='button';b.addEventListener('click',fn);return b};
  const dialog=make('dialog','duda-dialog');dialog.setAttribute('aria-labelledby','duda-dialog-title');
  const heading=make('h2','','Espaço da Duda');heading.id='duda-dialog-title';
  const close=action('×',()=>dialog.close());close.className='duda-close';close.setAttribute('aria-label','Fechar');
  const body=make('div');dialog.append(heading,close,body);document.body.append(dialog);
  dialog.addEventListener('close',()=>body.replaceChildren());
  const dateFmt=new Intl.DateTimeFormat('pt-BR',{dateStyle:'medium',timeStyle:'short',timeZone:'America/Sao_Paulo'});
  const formatDate=d=>{try{return dateFmt.format(new Date(d))}catch{return ''}};
  const isPrivate=()=>!!session;
  const identity=e=>e?.initialized===true?e.iv:'empty';
  const clone=e=>JSON.parse(JSON.stringify(e));
  function logout(){
    generation++;session=null;comments=[];envelope=null;published=null;draftSaved=false;localOnly=false;draftBase=null;preserveDraftOnSave=false;busy=false;
    clearTimeout(expiryTimer);if(dialog.open)dialog.close();body.replaceChildren();renderAll();
  }
  function extendSession(){clearTimeout(expiryTimer);expiryTimer=setTimeout(logout,30*60*1000)}
  async function fetchPublished(){
    if(location.protocol==='file:')throw new Error('O navegador bloqueou a leitura automática do arquivo local. Selecione comentarios.json abaixo ou abra pelo localhost.');
    if(!window.crypto?.subtle)throw new Error('Abra o endereço http://127.0.0.1:8000 para ativar a criptografia.');
    let res;
    try{res=await fetch('./comentarios.json',{cache:'no-store',credentials:'same-origin'});}
    catch{throw new Error('Não foi possível acessar o JSON. Confirme se o servidor localhost está aberto.');}
    if(!res.ok)throw new Error('O arquivo comentarios.json não foi encontrado. Confira se foi extraído na mesma pasta do index.html.');
    try{return await res.json()}catch{throw new Error('O arquivo comentarios.json está inválido. Confira a extração do ZIP.')}
  }
  function loadDraft(){
    try{const raw=localStorage.getItem(storageKey);return raw?JSON.parse(raw):null}catch{return null}
  }
  function saveDraft(next){
    try{
      const previous=loadDraft();
      if(previous?.envelope?.initialized && (preserveDraftOnSave||previous.envelope.salt!==next.salt)){
        localStorage.setItem(backupKey,JSON.stringify(previous));
        preserveDraftOnSave=false;
      }
      localStorage.setItem(storageKey,JSON.stringify({base:draftBase??identity(published),envelope:next}));
      return true;
    }catch{return false}
  }
  function exportJSON(){
    if(!isPrivate()||!envelope?.initialized)return;
    const blob=new Blob([JSON.stringify(envelope,null,2)+'\n'],{type:'application/json'});
    const url=URL.createObjectURL(blob),a=make('a');a.href=url;a.download='comentarios.json';
    document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);
  }
  async function importJSON(file,message){
    if(!isPrivate()||!file)return;
    if(file.size>1500000){message.textContent='O arquivo está grande demais.';return}
    message.textContent='Verificando arquivo…';
    const attempt=generation;
    try{
      const next=JSON.parse(await file.text());
      // The export must belong to this vault: it carries the same KDF salt.
      if(next.salt!==envelope.salt)throw new Error('Este arquivo pertence a outro espaço de lembranças.');
      // The current non-extractable key decrypts the imported file without keeping the password.
      const imported=await store.openWithKey(session,next);
      if(attempt!==generation)return;
      if(!confirm('Abrir este arquivo de lembranças? A versão atual continuará no repositório; o rascunho deste dispositivo será substituído.'))return;
      envelope=next;comments=imported;draftBase=identity(published);
      draftSaved=saveDraft(next);localOnly=identity(next)!==identity(published);
      renderAll();login();
    }catch(error){if(attempt===generation)message.textContent=error.message||'Arquivo inválido.'}
  }
  function login(){
    body.replaceChildren();
    if(isPrivate()){
      body.append(make('p','',session.role==='duda'?'Duda, registre aqui o seu jeito de lembrar a nossa história.':'Lê, leia as lembranças e copie o que deseja incorporar ao livro.'));
      if(localOnly)body.append(make('p','duda-local-state',draftSaved?'Há uma versão criptografada neste aparelho, ainda não publicada no site.':'O rascunho está somente nesta sessão. Exporte antes de fechar.'));
      body.append(action(session.role==='duda'?'Exportar JSON para o Lê':'Exportar JSON para publicar',exportJSON,true));
      const importLabel=make('label','duda-import-label','Abrir JSON recebido');
      const file=make('input');file.type='file';file.accept='.json,application/json';importLabel.append(file);
      const message=make('div','duda-message');message.setAttribute('role','status');
      file.addEventListener('change',()=>{const selected=file.files[0];file.value='';importJSON(selected,message)});
      body.append(importLabel,message,action('Sair do espaço de lembranças',logout));
      return;
    }
    const form=make('form');
    form.append(make('p','','Escolha seu perfil e informe a senha compartilhada para abrir as lembranças.'));
    const roleLabel=make('label','','Quem está entrando?');
    const role=make('select');
    for(const [value,name] of [['duda','Duda — escrever'],['le','Lê — ler']]){const opt=make('option','',name);opt.value=value;role.append(opt)}
    roleLabel.append(role);
    const passwordLabel=make('label','','Senha das lembranças');
    const pwd=make('input');pwd.type='password';pwd.autocomplete='off';pwd.autocapitalize='none';pwd.spellcheck=false;pwd.required=true;pwd.maxLength=256;passwordLabel.append(pwd);
    const reveal=action('Mostrar senha',()=>{const visible=pwd.type==='password';pwd.type=visible?'text':'password';reveal.textContent=visible?'Ocultar senha':'Mostrar senha';});
    reveal.className='duda-show-password';
    let usePublishedOnly=false;
    let selectedLocalFile=null;
    const fileLabel=make('label','duda-import-label','Selecionar comentarios.json manualmente');
    const localFile=make('input');localFile.type='file';localFile.accept='.json,application/json';fileLabel.append(localFile);
    fileLabel.hidden=true;
    localFile.addEventListener('change',()=>{selectedLocalFile=localFile.files?.[0]||null;if(selectedLocalFile)message.textContent='Arquivo selecionado. Informe a senha e toque em Entrar.';});
    const original=action('Tentar com o arquivo original',()=>{usePublishedOnly=true;message.textContent='Digite novamente a senha e toque em Entrar. Seu rascunho não será apagado.';pwd.focus()});
    original.hidden=true;
    const submit=make('button','duda-primary','Entrar');submit.type='submit';
    const message=make('div','duda-message');message.setAttribute('role','status');
    form.append(roleLabel,passwordLabel,reveal,submit,message,original,fileLabel);
    form.addEventListener('submit',async e=>{
      e.preventDefault();submit.disabled=true;message.textContent='Abrindo lembranças…';
      const attempt=++generation, selectedRole=role.value;
      let usedDraft=false, loadingFile=true;
      try{
        let remote;
        if(selectedLocalFile){
          if(selectedLocalFile.size>1500000)throw new Error('O arquivo está grande demais.');
          try{remote=JSON.parse(await selectedLocalFile.text())}
          catch{throw new Error('O JSON selecionado não é válido. Escolha comentarios.json do ZIP.')}
        }else remote=await fetchPublished();
        loadingFile=false;
        if(attempt!==generation)return;
        published=remote;draftBase=identity(remote);
        let next=remote;
        const draft=loadDraft();
        if(!usePublishedOnly&&draft?.envelope?.initialized===true && identity(draft.envelope)!==identity(remote)){
          if(draft.base===identity(remote)){next=draft.envelope;draftBase=draft.base;usedDraft=true;}
          else if(confirm('Existe um rascunho neste dispositivo e o site foi atualizado. Deseja abrir o rascunho local para exportá-lo? Cancelar abre a versão publicada.')){next=draft.envelope;draftBase=draft.base;usedDraft=true;}
        }
        let opened;
        if(next.initialized===false){
          if(!localPreview)throw new Error('O espaço está aguardando a configuração inicial.');
          if(selectedRole!=='duda')throw new Error('Configure a primeira versão no perfil Duda.');
          opened=await store.initialize(pwd.value);
          next=await store.seal(opened,[]);
          if(attempt!==generation)return;
          draftSaved=saveDraft(next);
        }else{
          try{opened=await store.unlock(pwd.value,next)}
          catch(error){
            const trimmed=pwd.value.trim();
            if(trimmed===pwd.value)throw error;
            opened=await store.unlock(trimmed,next);
          }
        }
        if(attempt!==generation)return;
        preserveDraftOnSave=usePublishedOnly&&!!draft?.envelope;
        session={...opened,role:selectedRole};comments=opened.comments;envelope=next;pwd.value='';
        localOnly=identity(next)!==identity(remote);draftSaved=localOnly&&identity(loadDraft()?.envelope)===identity(next);
        extendSession();dialog.close();renderAll();
      }catch(error){if(attempt===generation){message.textContent=usedDraft?'Não foi possível abrir o rascunho local com essa senha. Você pode tentar o arquivo original sem apagar o rascunho.':error.message;original.hidden=!usedDraft;if(loadingFile)fileLabel.hidden=false;submit.disabled=false;pwd.value=''}}
    });
    body.append(form);
  }
  function open(){login();if(!dialog.open)dialog.showModal()}
  button.addEventListener('click',open);
  function renderAll(){
    button.setAttribute('aria-label',isPrivate()?'Gerenciar e exportar lembranças':'Abrir espaço de lembranças da Duda');
    for(const [id,card] of cards)renderCard(id,card);
  }
  function renderCard(id,card){
    card.replaceChildren();card.classList.toggle('duda-note-locked',!isPrivate());
    if(!isPrivate()){card.append(action('♡ Lembranças da Duda',open));return}
    card.append(make('h4','duda-note-title','♡ Pelas palavras da Duda'));
    const list=comments.filter(c=>c.passageId===id);
    if(!list.length)card.append(make('p','',session.role==='duda'?'O que você lembra desse momento?':'Ainda não há lembranças neste trecho.'));
    for(const comment of list){
      const entry=make('div','duda-entry');
      entry.append(make('div','duda-entry-text',comment.text),make('div','duda-entry-date','Duda · '+formatDate(comment.updatedAt||comment.createdAt)));
      const actions=make('div','duda-actions');
      if(session.role==='duda'){
        actions.append(action('Editar',()=>editor(card,id,comment)));
        actions.append(action('Excluir',async()=>{if(confirm('Remover esta lembrança do rascunho?'))await change(id,'DELETE',comment.id,null,card)}));
      }else actions.append(action('Copiar para o livro',async()=>{try{await navigator.clipboard.writeText(comment.text);status(card,'Lembrança copiada.')}catch{status(card,'Selecione o texto para copiá-lo.')}}));
      entry.append(actions);card.append(entry);
    }
    if(session.role==='duda')card.append(action('Escrever lembrança',()=>editor(card,id),true));
  }
  function status(card,content){
    let m=card.querySelector('.duda-message');if(!m){m=make('div','duda-message');m.setAttribute('role','status');card.append(m)}m.textContent=content;
  }
  function editor(card,id,comment){
    if(!isPrivate()||session.role!=='duda')return;
    const prev=card.querySelector('form');if(prev)prev.remove();
    const form=make('form'),textarea=make('textarea');textarea.maxLength=4000;textarea.required=true;textarea.value=comment?.text||'';textarea.setAttribute('aria-label','Sua lembrança');
    const actions=make('div','duda-actions'),submit=make('button','duda-primary','Salvar lembrança');submit.type='submit';
    actions.append(submit,action('Cancelar',()=>form.remove()));form.append(textarea,actions);card.append(form);textarea.focus();
    form.addEventListener('submit',async e=>{
      e.preventDefault();if(!textarea.value.trim()){status(card,'Escreva uma lembrança antes de salvar.');return}
      submit.disabled=true;await change(id,comment?'PUT':'POST',comment?.id,textarea.value.trim(),card);submit.disabled=false;
    });
  }
  async function change(passageId,method,id,text,card){
    if(!isPrivate()||session.role!=='duda'||busy)return;
    busy=true;const current=generation;
    try{
      status(card,'Criptografando…');const updated=clone(comments);const now=new Date().toISOString();
      if(method==='POST')updated.push({id:crypto.randomUUID(),passageId,text,createdAt:now,updatedAt:now});
      else{
        const index=updated.findIndex(c=>c.id===id&&c.passageId===passageId);
        if(index<0)throw new Error('Lembrança não encontrada.');
        if(method==='DELETE')updated.splice(index,1);else Object.assign(updated[index],{text,updatedAt:now});
      }
      const next=await store.seal(session,updated);
      if(current!==generation)return;
      envelope=next;comments=updated;localOnly=true;draftSaved=saveDraft(next);extendSession();
      renderCard(passageId,card);status(card,draftSaved?'Rascunho salvo neste aparelho. Exporte para enviar ao Lê.':'Rascunho somente nesta sessão. Exporte antes de fechar.');
      card.append(action('Exportar JSON',exportJSON));
    }catch(error){if(current===generation)status(card,error.message)}
    finally{if(current===generation)busy=false}
  }
  for(const item of items){
    const card=make('section','duda-note');card.setAttribute('aria-label','Lembranças da Duda');
    cards.set(item.dataset.passageId,card);item.append(card);
  }
  addEventListener('pagehide',logout);
  renderAll();
})();
