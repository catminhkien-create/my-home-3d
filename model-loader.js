/* Lossless, encrypted model delivery. The key is supplied only in the URL fragment. */
window.loadPrivateHouse = async function(token, progress) {
  if (!window.crypto || !crypto.subtle) throw new Error('Cần mở website bằng HTTPS.');
  if (typeof DecompressionStream === 'undefined') throw new Error('Hãy cập nhật Safari (iOS 16.4 trở lên) hoặc Chrome để mở mô hình.');
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw new Error('Đường link thiếu hoặc sai mã mở nhà.');
  const raw = Uint8Array.from(atob(token.replace(/-/g,'+').replace(/_/g,'/')+'='), c=>c.charCodeAt(0));
  const key = await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['decrypt']);
  async function get(url) {const r=await fetch(url,{referrerPolicy:'no-referrer'});if(!r.ok)throw new Error('Không tải được dữ liệu ('+r.status+').');return r;}
  const manifest=await (await get('manifest.json')).json();
  const model=new Uint8Array(manifest.size);let loaded=0;
  for (const part of manifest.parts) {
    const packed=new Uint8Array(await (await get(part.file.split('/').pop())).arrayBuffer());
    let compressed;try {compressed=await crypto.subtle.decrypt({name:'AES-GCM',iv:packed.subarray(0,12)},key,packed.subarray(12));} catch(e) {throw new Error('Mã mở nhà không đúng hoặc dữ liệu tải về bị lỗi.');}
    const stream=new Blob([compressed]).stream().pipeThrough(new DecompressionStream('gzip'));
    const decoded=new Uint8Array(await new Response(stream).arrayBuffer());
    if(decoded.length!==part.size)throw new Error('Dữ liệu mô hình không đầy đủ.');
    model.set(decoded,part.offset);loaded+=decoded.length;progress(loaded/manifest.size);
  }
  if (new DataView(model.buffer).getUint32(0,true)!==0x46546c67)throw new Error('Mô hình không đúng định dạng GLB.');
  return model.buffer;
};
