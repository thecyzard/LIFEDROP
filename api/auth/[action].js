const crypto = require('node:crypto');
const A = require('./_lib');

module.exports = async function handler(req, res) {
  try {
    A.config();
    const action = String(req.query.action || '').toLowerCase();
    if (!A.sameOrigin(req)) return A.json(res, 403, { error:'Request origin could not be verified.' });

    if (action === 'session') {
      if (!A.method(req,res,['GET'])) return;
      const session = await A.getSession(req,res);
      return A.json(res,200,{ user:session?.user || null });
    }

    if (action === 'google') {
      if (!A.method(req,res,['GET'])) return;
      const role = ['patient','donor'].includes(String(req.query.role)) ? String(req.query.role) : 'patient';
      const verifier = crypto.randomBytes(32).toString('base64url');
      const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
      const requestOrigin = `${req.headers['x-forwarded-proto'] || 'https'}://${req.headers.host}`;
      const appUrl = (process.env.APP_URL || requestOrigin).replace(/\/$/,'');
      const canonicalOrigin = new URL(appUrl).origin;
      // Start and finish OAuth on one canonical host so the HttpOnly PKCE cookie
      // is not lost when apex/www/preview hosts redirect between one another.
      if (new URL(requestOrigin).origin !== canonicalOrigin) {
        res.statusCode=302; res.setHeader('Location',`${appUrl}/api/auth/google?role=${encodeURIComponent(role)}`); return res.end();
      }
      const callback = `${appUrl}/api/auth/callback`;
      A.setCookie(res,A.OAUTH_COOKIE,A.encrypt({verifier,role,callback}),600);
      const u = new URL(`${process.env.SUPABASE_URL.replace(/\/$/,'')}/auth/v1/authorize`);
      u.searchParams.set('provider','google'); u.searchParams.set('redirect_to',callback); u.searchParams.set('code_challenge',challenge); u.searchParams.set('code_challenge_method','s256');
      // Supabase owns and validates OAuth state. Our PKCE verifier cookie binds
      // the returned authorization code to the browser that initiated the flow.
      res.statusCode=302; res.setHeader('Location',u.toString()); return res.end();
    }

    if (action === 'callback') {
      if (!A.method(req,res,['GET'])) return;
      const packed=A.cookie(req,A.OAUTH_COOKIE); A.clearCookie(res,A.OAUTH_COOKIE);
      if (req.query.error) { res.statusCode=302; res.setHeader('Location',`${(process.env.APP_URL||'').replace(/\/$/,'')}/?auth_error=google`); return res.end(); }
      if (!packed || !req.query.code) return A.json(res,400,{error:'Google sign-in could not be completed. Please start again from the LIFEDROP sign-in page.'});
      const oauth=A.decrypt(packed);
      const tokens=await A.authFetch('token?grant_type=pkce',{method:'POST',body:JSON.stringify({auth_code:req.query.code,code_verifier:oauth.verifier})});
      const sid=await A.saveSession(tokens); A.issueCookie(res,sid);
      const appUrl=(process.env.APP_URL||`${req.headers['x-forwarded-proto']||'https'}://${req.headers.host}`).replace(/\/$/,'');
      res.statusCode=302; res.setHeader('Location',`${appUrl}/?oauth_role=${encodeURIComponent(oauth.role)}`); return res.end();
    }

    if (!A.method(req,res,['POST'])) return;
    const input=await A.body(req);

    if (action === 'login') {
      await A.rateLimit(req,'login',10,900);
      const email=String(input.email||'').trim().toLowerCase(), password=String(input.password||'');
      if (!email || !password) return A.json(res,400,{error:'Enter your email and password.'});
      const tokens=await A.authFetch('token?grant_type=password',{method:'POST',body:JSON.stringify({email,password})});
      const sid=await A.saveSession(tokens); A.issueCookie(res,sid); return A.json(res,200,{user:tokens.user});
    }

    if (action === 'signup') {
      await A.rateLimit(req,'signup',5,3600);
      const email=String(input.email||'').trim().toLowerCase(), password=String(input.password||'');
      const profile=input.profile && typeof input.profile==='object' ? input.profile : {};
      if (!email || !password) return A.json(res,400,{error:'Email and password are required.'});
      const result=await A.authFetch('signup',{method:'POST',body:JSON.stringify({email,password,data:profile})});
      if (result.access_token && result.user) { const sid=await A.saveSession(result); A.issueCookie(res,sid); }
      return A.json(res,200,{user:result.user||null,verification_required:!result.access_token});
    }

    if (action === 'verify') {
      await A.rateLimit(req,'verify',10,900);
      const email=String(input.email||'').trim().toLowerCase(), token=String(input.token||'').trim(), type=String(input.type||'');
      if (!email || !/^\d{6,8}$/.test(token) || !['signup','recovery'].includes(type)) return A.json(res,400,{error:'Enter the valid email verification code.'});
      const tokens=await A.authFetch('verify',{method:'POST',body:JSON.stringify({email,token,type})});
      if (tokens.access_token && tokens.user) { const sid=await A.saveSession(tokens); A.issueCookie(res,sid); }
      return A.json(res,200,{user:tokens.user||null,recovery:type==='recovery'});
    }

    if (action === 'recovery') {
      await A.rateLimit(req,'recovery',5,3600);
      const email=String(input.email||'').trim().toLowerCase();
      if (!email) return A.json(res,400,{error:'Enter your email address.'});
      await A.authFetch('recover',{method:'POST',body:JSON.stringify({email})});
      return A.json(res,200,{ok:true});
    }

    if (action === 'update-password') {
      const password=String(input.password||'');
      if (password.length<12) return A.json(res,400,{error:'Use at least 12 characters for your new password.'});
      const session=await A.getSession(req,res); if(!session) return A.json(res,401,{error:'Your recovery session has expired. Request a new code.'});
      await A.authFetch('user',{method:'PUT',headers:{Authorization:`Bearer ${session.accessToken}`},body:JSON.stringify({password})});
      await A.deleteSession(session.sidHash); A.clearSessionCookie(res);
      return A.json(res,200,{ok:true});
    }

    if (action === 'logout') {
      const session=await A.getSession(req,res);
      if(session) { try { await A.authFetch('logout',{method:'POST',headers:{Authorization:`Bearer ${session.accessToken}`},body:'{}'}); } catch {} await A.deleteSession(session.sidHash); }
      A.clearSessionCookie(res); return A.json(res,200,{ok:true});
    }

    return A.json(res,404,{error:'Unknown authentication action.'});
  } catch(e) { A.handleError(res,e); }
};
