/* Client-side encryption for the public comments JSON. No embedded secrets. */
(function (root) {
  'use strict';
  const utf8 = new TextEncoder(), decoder = new TextDecoder('utf-8', {fatal:true});
  const iterations = 600000;
  const context = utf8.encode('entre-nos-duda-e-le/comments/v1');
  const initial = Object.freeze({version:1, initialized:false});
  function toBase64(bytes) {
    const b = new Uint8Array(bytes);
    let raw = '';
    for (let i = 0; i < b.length; i += 8192) raw += String.fromCharCode(...b.subarray(i, i + 8192));
    return btoa(raw);
  }
  function fromBase64(value) {
    if (typeof value !== 'string' || value.length > 1400000) throw new Error('Arquivo de lembranças inválido.');
    return Uint8Array.from(atob(value.replace(/\s/g,'')), c => c.charCodeAt(0));
  }
  function ensureCrypto() {
    if (!root.crypto?.subtle) throw new Error('Abra o site por HTTPS ou localhost para usar o espaço privado.');
  }
  async function derive(password,salt) {
    ensureCrypto();
    const input = await root.crypto.subtle.importKey('raw',utf8.encode(password),'PBKDF2',false,['deriveKey']);
    return root.crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations,hash:'SHA-256'},input,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  }
  function randomBytes(length) {ensureCrypto();return root.crypto.getRandomValues(new Uint8Array(length));}
  async function initialize(password) {
    if (password.length < 12 || password.length > 256) throw new Error('Escolha uma senha exclusiva com pelo menos 12 caracteres.');
    const salt = randomBytes(16);
    return {key:await derive(password,salt),salt,comments:[]};
  }
  function checkComments(comments) {
    if (!Array.isArray(comments) || comments.length>1000) throw new Error('Arquivo de lembranças inválido.');
    for(const c of comments){
      if (!c || typeof c.id!=='string' || typeof c.passageId!=='string' || typeof c.text!=='string' ||
        c.text.length>4000 || typeof c.createdAt!=='string' || typeof c.updatedAt!=='string') throw new Error('Lembrança inválida.');
    }
    return comments;
  }
  async function unlock(password, envelope) {
    ensureCrypto();
    if (envelope.version !== 1 || envelope.initialized !== true || envelope.kdf !== 'PBKDF2-SHA256' ||
        envelope.iterations !== iterations || envelope.cipher !== 'AES-256-GCM') throw new Error('Formato de lembranças não reconhecido.');
    const salt=fromBase64(envelope.salt),iv=fromBase64(envelope.iv);
    if(salt.length!==16||iv.length!==12)throw new Error('Arquivo de lembranças inválido.');
    const key=await derive(password,salt);
    const comments=await openWithKey({key,salt},envelope);
    return {key,salt,comments};
  }
  async function openWithKey(session,envelope) {
    ensureCrypto();
    if(envelope.version!==1||envelope.initialized!==true||envelope.kdf!=='PBKDF2-SHA256'||
      envelope.iterations!==iterations||envelope.cipher!=='AES-256-GCM'||envelope.salt!==toBase64(session.salt))
        throw new Error('Formato de lembranças não reconhecido.');
    const iv=fromBase64(envelope.iv);
    if(iv.length!==12)throw new Error('Arquivo de lembranças inválido.');
    try {
      const plain=await root.crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:context},session.key,fromBase64(envelope.data));
      return checkComments(JSON.parse(decoder.decode(plain)));
    } catch {throw new Error('Senha incorreta ou arquivo de lembranças alterado.');}
  }
  async function seal(session,comments) {
    ensureCrypto();checkComments(comments);
    const iv = randomBytes(12),plain=utf8.encode(JSON.stringify(comments));
    if(plain.length>700000)throw new Error('Limite do arquivo de lembranças atingido.');
    const encrypted=await root.crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:context},session.key,plain);
    return {version:1,initialized:true,cipher:'AES-256-GCM',kdf:'PBKDF2-SHA256',iterations,
      salt:toBase64(session.salt),iv:toBase64(iv),data:toBase64(encrypted)};
  }
  root.DudaStore={initial,initialize,unlock,seal,openWithKey};
  if (typeof module!=='undefined') module.exports=root.DudaStore;
})(globalThis);
