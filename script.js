const indicators = [
  ["Alamat IP sebagai Domain","Mengidentifikasi penggunaan alamat IP numerik sebagai pengganti nama domain."],
  ["Karakter dan Simbol Aneh","Memeriksa simbol @, kode Punycode, tanda hubung berlebihan, dan subdomain bertumpuk."],
  ["URL Terlalu Panjang","Menandai URL yang panjangnya melebihi ambang batas aturan sistem."],
  ["Kata Kunci Pancingan","Mengenali kata seperti login, verify, secure, account, dan beasiswa."],
  ["Pola Menyerupai Situs Resmi","Mengidentifikasi pola nama domain yang menyerupai nama institusi populer."],
  ["Layanan Pemendek Tautan","Mendeteksi layanan pemendek URL seperti bit.ly dan tinyurl."],
  ["Protokol HTTPS dan Port Jaringan","Memeriksa protokol HTTP/HTTPS dan penggunaan port yang tidak umum."],
  ["Ekstensi Domain (TLD) Berisiko","Memeriksa ekstensi domain berdasarkan daftar aturan sederhana."]
];
const indicatorGrid = document.getElementById("indicatorGrid");
indicators.forEach((item,i)=>{const card=document.createElement("article");card.className="indicator-card";card.innerHTML=`<span class="num">0${i+1}</span><h3>${item[0]}</h3><p>${item[1]}</p>`;indicatorGrid.appendChild(card);});

const suspiciousKeywords = ["login","verify","secure","account","beasiswa"," hadiah","update","password","confirm"];
const shorteners = ["bit.ly","tinyurl.com","t.co","is.gd","cutt.ly","rb.gy","goo.gl"];
const riskyTlds = ["zip","mov","country","click","top","work","gq","tk"];
const knownBrands = ["google","microsoft","unesa","bri","bni","mandiri","facebook","instagram","paypal"];
let currentFilter="Semua";
let historyItems=JSON.parse(localStorage.getItem("phishguard-history")||"[]");

function analyze(raw){
  let value=raw.trim();
  if(!/^https?:\/\//i.test(value)) value="https://"+value;
  let parsed;
  try{parsed=new URL(value);}catch(e){throw new Error("Format URL tidak valid. Periksa kembali tautan yang dimasukkan.");}
  const host=parsed.hostname.toLowerCase();
  const full=value.toLowerCase();
  const labels=host.split(".");
  const checks=[];
  const add=(name,detail,hit)=>checks.push({name,detail,hit});
  const ip=/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host);
  add(indicators[0][0],"Host menggunakan alamat IP numerik.",ip);
  const odd=full.includes("@")||host.includes("xn--")||((host.match(/-/g)||[]).length>=3)||labels.length>=5;
  add(indicators[1][0],"Terdapat simbol @, Punycode, tanda hubung berlebihan, atau subdomain bertumpuk.",odd);
  add(indicators[2][0],"Panjang URL melebihi 75 karakter.",value.length>75);
  const keyword=suspiciousKeywords.some(k=>full.includes(k.trim()));
  add(indicators[3][0],"URL memuat kata kunci yang sering digunakan untuk mendorong tindakan pengguna.",keyword);
  const lookalike=knownBrands.some(b=>host.includes(b) && !host===b);
  const brandPattern=knownBrands.some(b=>host.includes(b) && host!==b+".com" && !host.endsWith("."+b+".ac.id") && host.split(".").some((part,i)=>i>0&&part===b));
  add(indicators[4][0],"Nama institusi atau merek muncul pada bagian subdomain/pola domain yang perlu diverifikasi.",brandPattern);
  add(indicators[5][0],"Host menggunakan layanan pemendek URL yang dikenal.",shorteners.includes(host));
  add(indicators[6][0],"URL menggunakan HTTP atau port jaringan yang tidak umum.",parsed.protocol!=="https:" || (parsed.port!=="" && !["443","80"].includes(parsed.port)));
  const tld=host.split(".").pop();
  add(indicators[7][0],"Ekstensi domain termasuk dalam daftar TLD yang ditandai oleh aturan sederhana.",riskyTlds.includes(tld));
  const hits=checks.filter(c=>c.hit).length;
  // Kategori adalah heuristik proyek, bukan verifikasi keamanan atau klasifikasi forensik.
  let status=hits>=4?"Phishing":hits>=1?"Mencurigakan":"Aman";
  return {url:value,host,status,hits,checks,time:new Date().toLocaleString("id-ID")};
}
function saveHistory(result){historyItems.unshift(result);historyItems=historyItems.slice(0,100);localStorage.setItem("phishguard-history",JSON.stringify(historyItems));renderHistory();}
function runCheck(raw){
  const error=document.getElementById("inputError");error.textContent="";
  try{
    const result=analyze(raw);
    showResult(result);saveHistory(result);
    document.getElementById("panelTitle").textContent=result.status==="Aman"?"Tidak ada indikator terpicu":result.status==="Phishing"?"Banyak indikator terdeteksi":"Terdeteksi ciri yang perlu diwaspadai";
    document.getElementById("panelText").textContent=`${result.hits} dari 8 indikator terpenuhi. Tetap verifikasi tautan melalui sumber resmi.`;
    document.getElementById("hasilSection").hidden=false;
    document.getElementById("hasilSection").scrollIntoView({behavior:"smooth",block:"start"});
  }catch(e){error.textContent=e.message;}
}
function showResult(r){
  const section=document.getElementById("resultCard");
  const hits=r.checks.filter(c=>c.hit), misses=r.checks.filter(c=>!c.hit);
  const suggestions=["Verifikasi alamat tautan melalui situs atau kontak resmi pengirim.","Jangan memasukkan kata sandi, PIN, atau kode OTP pada halaman yang belum terverifikasi.","Jika menggunakan pemendek URL, cari tahu alamat tujuan melalui kanal pemeriksaan tepercaya."];
  section.innerHTML=`<div class="result-head ${r.status}"><small>Risiko berdasarkan aturan · ${r.time} · ${r.hits} dari 8 indikator terpenuhi</small><h3>${r.status}</h3><p>${r.status==="Aman"?"Tidak ada indikator yang terpenuhi berdasarkan aturan pemeriksaan. Hasil ini bukan jaminan situs bebas ancaman.":r.status==="Phishing"?"Banyak karakteristik berisiko terdeteksi. Hindari memasukkan informasi pribadi dan lakukan verifikasi melalui kanal resmi.":"Tautan memiliki karakteristik yang perlu diwaspadai. Jangan memasukkan informasi pribadi sebelum memastikan keasliannya."}</p></div>
  <div class="result-body"><div><h4>Bedah Struktur Tautan</h4><div class="url-break">${escapeHtml(r.url)}</div><div class="finding"><b>Protokol</b>${r.url.startsWith("https:")?"HTTPS":"HTTP / tidak aman atau tidak dicantumkan secara eksplisit"}</div><div class="finding"><b>Domain</b>${escapeHtml(r.host)}</div><div class="finding"><b>Panjang URL</b>${r.url.length} karakter</div><h4 style="margin-top:22px">Indikator Risiko Terdeteksi (${hits.length})</h4>${hits.length?hits.map(c=>`<div class="finding"><b>⚠ ${c.name}</b>${c.detail}</div>`).join(""):"<p>Tidak ada indikator yang terpenuhi.</p>"}<h4 style="margin-top:22px">Indikator Tidak Terpenuhi (${misses.length})</h4>${misses.map(c=>`<div class="finding"><b>✓ ${c.name}</b>Tidak terdeteksi berdasarkan aturan sistem.</div>`).join("")}</div><aside class="recommend"><h4>Langkah yang Disarankan</h4><ol>${suggestions.map(s=>`<li>${s}</li>`).join("")}</ol><p style="font-size:11px;color:#bdd1e5;line-height:1.6">PHISHGUARD menganalisis pola URL secara statis. Sistem tidak memeriksa isi halaman, reputasi domain secara langsung, atau menjamin keamanan situs.</p></aside></div>`;
}
function escapeHtml(s){return s.replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function renderHistory(){
  const q=document.getElementById("searchHistory").value.toLowerCase();
  const list=historyItems.filter(x=>(currentFilter==="Semua"||x.status===currentFilter)&&(x.url.toLowerCase().includes(q)||x.host.toLowerCase().includes(q)));
  document.getElementById("historyBody").innerHTML=list.map((x)=>`<tr><td><b>${escapeHtml(x.url)}</b><br><small>Domain: ${escapeHtml(x.host)}</small></td><td><span class="status ${x.status}">${x.status}</span></td><td>${x.hits}/8</td><td>${x.time}</td><td><button class="secondary view-history" data-url="${encodeURIComponent(x.url)}">Detail</button></td></tr>`).join("");
  document.getElementById("emptyHistory").hidden=list.length>0;
  document.querySelectorAll(".view-history").forEach(b=>b.addEventListener("click",()=>runCheck(decodeURIComponent(b.dataset.url))));
}
document.getElementById("checkBtn").addEventListener("click",()=>runCheck(document.getElementById("urlInput").value));
document.getElementById("urlInput").addEventListener("keydown",e=>{if(e.key==="Enter")runCheck(e.target.value);});
document.querySelectorAll(".sample").forEach(b=>b.addEventListener("click",()=>{document.getElementById("urlInput").value=b.dataset.url;runCheck(b.dataset.url);}));
document.querySelectorAll(".filter").forEach(b=>b.addEventListener("click",()=>{currentFilter=b.dataset.filter;document.querySelectorAll(".filter").forEach(x=>x.classList.toggle("active",x===b));renderHistory();}));
document.getElementById("searchHistory").addEventListener("input",renderHistory);
document.getElementById("clearBtn").addEventListener("click",()=>{if(confirm("Hapus seluruh riwayat pemeriksaan pada browser ini?")){historyItems=[];localStorage.removeItem("phishguard-history");renderHistory();}});
document.getElementById("csvBtn").addEventListener("click",()=>{
  const rows=[["URL","Domain","Status","Indikator Terpenuhi","Waktu"],...historyItems.map(x=>[x.url,x.host,x.status,`${x.hits}/8`,x.time])];
  const csv=rows.map(row=>row.map(v=>`"${String(v).replace(/"/g,'""')}"`).join(",")).join("\r\n");
  const blob=new Blob(["\ufeff"+csv],{type:"text/csv;charset=utf-8;"});
  const a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download="riwayat-phishguard.csv";a.click();URL.revokeObjectURL(a.href);
});
renderHistory();
