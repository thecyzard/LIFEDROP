const A = require('./_lib');

function safeDestination(value, appUrl) {
  try {
    const target = new URL(value || '/', appUrl);
    if (!['https:','http:'].includes(target.protocol) || !target.hostname || target.username || target.password || /[\\\r\n]/.test(target.pathname)) return appUrl + '/';
    return target.href;
  } catch { return appUrl + '/'; }
}
function page(lang, tokenHash) {
  const sw = lang === 'sw';
  const title = sw ? 'Thibitisha mwaliko wako' : 'Confirm your invitation';
  const heading = sw ? 'Karibu LIFEDROP' : 'Welcome to LIFEDROP';
  const intro = sw ? 'Umefika kwenye ukurasa salama wa kukubali mwaliko wako. Bonyeza kitufe hapa chini ili kuthibitisha barua pepe na kuendelea.' : 'You are on the secure invitation acceptance page. Select the button below to verify your email and continue.';
  const button = sw ? 'Thibitisha na ujiunge' : 'Confirm and join LIFEDROP';
  const loading = sw ? 'Inathibitisha mwaliko…' : 'Verifying invitation…';
  const error = sw ? 'Mwaliko haukuweza kuthibitishwa. Huenda muda wake umeisha au kiungo tayari kimetumika. Omba mwaliko mpya kwa msimamizi.' : 'The invitation could not be verified. It may have expired or already been used. Ask the administrator to send a new invitation.';
  const safeToken = JSON.stringify(tokenHash);
  return `<!doctype html><html lang="${sw ? 'sw' : 'en'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><meta name="referrer" content="no-referrer"><title>${title} · LIFEDROP</title><style>:root{color-scheme:light dark}*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#f3f5f7;color:#202124;font-family:Inter,Arial,sans-serif}.card{width:min(100%,520px);padding:36px 30px;text-align:center;background:#fff;border:1px solid #e5e7eb;border-radius:16px;box-shadow:0 18px 50px #10182812}.logo{width:68px;height:68px;object-fit:contain}.brand{margin:10px 0 4px;font-weight:800;letter-spacing:2px}.tag{font-size:11px;letter-spacing:1.2px;color:#707780}.rule{height:1px;background:#e8e9eb;margin:24px 0}.copy{font-size:15px;line-height:1.7;color:#525a63}.btn{display:inline-block;margin-top:12px;padding:14px 22px;border:0;border-radius:7px;background:#B5122B;color:#fff;font-weight:700;font-size:14px;cursor:pointer}.btn:disabled{opacity:.65;cursor:wait}.status{min-height:24px;margin:16px 0 0;color:#B5122B;font-size:13px;line-height:1.5}@media(prefers-color-scheme:dark){body{background:#111315;color:#f5f5f5}.card{background:#1b1e21;border-color:#34383d;box-shadow:none}.copy{color:#c2c7cc}.rule{background:#34383d}.tag{color:#aab1b8}}</style></head><body><main class="card"><img class="logo" src="/lifedrop-logo.png" alt="LIFEDROP logo"><div class="brand">LIFEDROP</div><div class="tag">EVERY DROP. EVERY LIFE.</div><div class="rule"></div><h1>${heading}</h1><p class="copy">${intro}</p><button id="confirm" class="btn" type="button">${button}</button><p id="status" class="status" role="status" aria-live="polite"></p></main><script>
const tokenHash=${safeToken};
const button=document.getElementById('confirm');
const status=document.getElementById('status');
button.addEventListener('click',async()=>{button.disabled=true;button.textContent=${JSON.stringify(loading)};status.textContent='';try{const response=await fetch('/api/auth/invite-confirm',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','Accept':'application/json'},body:JSON.stringify({token_hash:tokenHash,type:'invite'})});const result=await response.json().catch(()=>({}));if(!response.ok||!result.ok)throw new Error(result.error||${JSON.stringify(error)});window.location.replace(result.redirect_url||'/');}catch(e){button.disabled=false;button.textContent=${JSON.stringify(button)};status.textContent=e.message||${JSON.stringify(error)};}});
</script></body></html>`;
}

module.exports = async function handler(req,res) {
  try {
    A.config();
    if (!A.method(req,res,['GET','POST'])) return;
    const appUrl=(process.env.APP_URL || `${req.headers['x-forwarded-proto']||'https'}://${req.headers.host}`).replace(/\/$/,'');

    if (req.method === 'GET') {
      const tokenHash=String(req.query.token_hash||'');
      const type=String(req.query.type||'');
      const lang=String(req.query.lang||'en')==='sw'?'sw':'en';
      if (!/^[a-f0-9]{32,256}$/i.test(tokenHash) || type!=='invite') {
        res.statusCode=400;res.setHeader('Content-Type','text/html; charset=utf-8');res.setHeader('Cache-Control','no-store');res.setHeader('Referrer-Policy','no-referrer');return res.end(page(lang,''));
      }
      res.statusCode=200;res.setHeader('Content-Type','text/html; charset=utf-8');res.setHeader('Cache-Control','no-store');res.setHeader('Referrer-Policy','no-referrer');return res.end(page(lang,tokenHash));
    }

    if (!A.sameOrigin(req)) return A.json(res,403,{error:'Request origin could not be verified.'});
    const input=await A.body(req);
    const tokenHash=String(input.token_hash||'');
    const type=String(input.type||'');
    if (!/^[a-f0-9]{32,256}$/i.test(tokenHash) || type!=='invite') return A.json(res,400,{error:'This invitation link is invalid. Ask the administrator to send a new invitation.'});

    const tokens=await A.authFetch('verify',{method:'POST',body:JSON.stringify({token_hash:tokenHash,type:'invite'})});
    if (!tokens.access_token || !tokens.user) throw new Error('Invitation verification did not return a valid session.');
    const sid=await A.saveSession(tokens);A.issueCookie(res,sid);
    const email=String(tokens.user.email||'').toLowerCase();
    if (email) {
      await A.adminRest(`ld_admin_invitations?email=eq.${encodeURIComponent(email)}&status=eq.pending`,{method:'PATCH',headers:{Prefer:'return=minimal'},body:JSON.stringify({status:'accepted',auth_user_id:tokens.user.id,accepted_at:new Date().toISOString()})}).catch(()=>{});
    }
    const next=tokens.user.user_metadata?.invitation_redirect_path || '/';
    const destination=safeDestination(next,appUrl);
    return A.json(res,200,{ok:true,redirect_url:destination});
  } catch(e) { A.handleError(res,e); }
};
