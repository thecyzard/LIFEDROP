const crypto = require('node:crypto');
const A = require('./_lib');

const HOSPITAL_BUCKET = 'ld-hospital-verification';
const cleanText = (value, max=300) => String(value ?? '').replace(/[\u0000-\u001f\u007f]/g,'').trim().slice(0,max);
const encodeStoragePath = value => String(value).split('/').map(encodeURIComponent).join('/');

async function hospitalStorage(path, options={}) {
  const base = String(process.env.SUPABASE_URL || '').replace(/\/$/,'');
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY || '';
  const response = await fetch(`${base}/storage/v1/${path}`, {
    ...options,
    headers: { apikey:key, Authorization:`Bearer ${key}`, 'Content-Type':'application/json', ...(options.headers||{}) }
  });
  const data = await response.json().catch(()=>({}));
  if (!response.ok) throw Object.assign(new Error(data.message || data.error || data.msg || 'Secure document storage request failed.'), {status:response.status});
  return data;
}

function hospitalStorageUrl(raw) {
  if (!raw) return null;
  const base = String(process.env.SUPABASE_URL || '').replace(/\/$/,'');
  if (!base) throw Object.assign(new Error('Secure document storage is not configured.'),{status:503});
  if (/^https?:\/\//i.test(raw)) return new URL(raw).toString();
  const relative = String(raw).startsWith('/storage/v1/') ? String(raw) : `/storage/v1${String(raw).startsWith('/')?raw:`/${raw}`}`;
  return new URL(relative, `${base}/`).toString();
}

async function hospitalSignedUrl(path, expires=300) {
  const data = await hospitalStorage(`object/sign/${HOSPITAL_BUCKET}/${encodeStoragePath(path)}`, {method:'POST',body:JSON.stringify({expiresIn:expires})});
  return hospitalStorageUrl(data.signedURL || data.signedUrl || data.url);
}

async function hospitalDocumentsAction(req,res) {
  const session = await A.getSession(req,res);
  if (!session?.user) return A.json(res,401,{error:'Please sign in to access hospital verification documents.'});
  const isAdmin = session.user.app_metadata?.role === 'admin';
  const isHospital = session.user.app_metadata?.role === 'hospital';
  const userId = session.user.id;
  async function membership() {
    const rows = await A.adminRest(`ld_facility_members?user_id=eq.${encodeURIComponent(userId)}&select=hospital_id,member_status,member_role,ld_facilities(id,verification_status)&limit=1`);
    const row = rows?.[0];
    if (!row?.hospital_id) throw Object.assign(new Error('No hospital facility is linked to this account.'),{status:403});
    return {facilityId:row.hospital_id,memberStatus:row.member_status,memberRole:row.member_role,facility:row.ld_facilities||null};
  }
  if (req.method === 'GET') {
    if (!A.method(req,res,['GET'])) return;
    if (isAdmin && String(req.query.all||'') === '1') {
      const rows = await A.adminRest('ld_hospital_documents?select=id,facility_id,user_id,document_type,storage_path,file_name,mime_type,size_bytes,review_status,review_reason,reviewed_by,reviewed_at,created_at,updated_at&order=created_at.desc&limit=500');
      const docs = await Promise.all((rows||[]).map(async row=>({...row,signed_url:await hospitalSignedUrl(row.storage_path,300).catch(()=>null)})));
      return A.json(res,200,docs);
    }
    if (String(req.query.mine||'') === '1') {
      if (!isHospital) return A.json(res,403,{error:'Hospital account access is required.'});
      const {facilityId} = await membership();
      const rows = await A.adminRest(`ld_hospital_documents?facility_id=eq.${encodeURIComponent(facilityId)}&user_id=eq.${encodeURIComponent(userId)}&select=id,facility_id,document_type,file_name,mime_type,size_bytes,review_status,review_reason,reviewed_at,created_at,updated_at,storage_path&order=created_at.desc&limit=100`);
      const docs = await Promise.all((rows||[]).map(async row=>({...row,signed_url:await hospitalSignedUrl(row.storage_path,300).catch(()=>null)})));
      return A.json(res,200,docs);
    }
    return A.json(res,403,{error:'You are not permitted to view these documents.'});
  }
  if (!A.method(req,res,['POST'])) return;
  const input = await A.body(req);
  const operation = cleanText(input.operation,40);
  if (operation === 'upload-url') {
    if (!isHospital) return A.json(res,403,{error:'Only hospital accounts can upload verification documents.'});
    await A.rateLimit(req,'hospital-document-upload',30,3600);
    const {facilityId,memberStatus,facility} = await membership();
    if (!['pending','active'].includes(memberStatus) || ['rejected','verified','suspended'].includes(facility?.verification_status)) return A.json(res,403,{error:'This facility cannot submit verification documents in its current status.'});
    const type=cleanText(input.document_type,20), fileName=cleanText(input.file_name,180), mime=cleanText(input.mime_type,80), size=Number(input.size_bytes);
    if (!['registration','license'].includes(type) || !fileName || mime !== 'application/pdf' || !Number.isSafeInteger(size) || size<1 || size>10485760 || !/\.pdf$/i.test(fileName)) return A.json(res,400,{error:'Upload a valid PDF file no larger than 10 MB.'});
    if (type === 'registration') {
      const existing=await A.adminRest(`ld_hospital_documents?facility_id=eq.${encodeURIComponent(facilityId)}&document_type=eq.registration&select=id&limit=1`);
      if (existing?.length) return A.json(res,409,{error:'A registration document is already on file. Contact support if it needs replacement.'});
    }
    const safeName=fileName.replace(/[^a-zA-Z0-9._-]+/g,'_').slice(-120);
    const storagePath=`${facilityId}/${userId}/${Date.now()}-${crypto.randomBytes(8).toString('hex')}-${safeName}`;
    const ticket=await hospitalStorage(`object/upload/sign/${HOSPITAL_BUCKET}/${encodeStoragePath(storagePath)}`,{method:'POST',body:JSON.stringify({})});
    const raw=ticket.url||ticket.signedURL||ticket.signedUrl;
    if (!raw) throw new Error('Supabase did not return a signed upload URL.');
    const uploadTarget=new URL(hospitalStorageUrl(raw));
    // Supabase may return the upload token separately from the relative URL.
    // Attach it server-side so the browser receives one complete, short-lived URL.
    if (ticket.token && !uploadTarget.searchParams.has('token')) uploadTarget.searchParams.set('token',String(ticket.token));
    return A.json(res,200,{upload_url:uploadTarget.toString(),facility_id:facilityId,storage_path:storagePath});
  }
  if (operation === 'register') {
    if (!isHospital) return A.json(res,403,{error:'Only hospital accounts can register verification documents.'});
    await A.rateLimit(req,'hospital-document-upload',30,3600);
    const {facilityId,memberStatus,facility} = await membership();
    const type=cleanText(input.document_type,20), path=cleanText(input.storage_path,500), fileName=cleanText(input.file_name,180), mime=cleanText(input.mime_type,80), size=Number(input.size_bytes);
    const prefix=`${facilityId}/${userId}/`, objectName=path.startsWith(prefix)?path.slice(prefix.length):'';
    const validObjectName=/^\d{13}-[a-f0-9]{16}-[A-Za-z0-9._-]{1,120}$/i.test(objectName) && !objectName.includes('..');
    if (!['pending','active'].includes(memberStatus) || ['rejected','verified','suspended'].includes(facility?.verification_status)) return A.json(res,403,{error:'This facility cannot submit verification documents in its current status.'});
    if (input.facility_id !== facilityId || !validObjectName || !['registration','license'].includes(type) || mime !== 'application/pdf' || !Number.isSafeInteger(size) || size<1 || size>10485760 || !/\.pdf$/i.test(fileName)) return A.json(res,400,{error:'The uploaded document details could not be validated.'});
    if (type === 'registration') {
      const existing=await A.adminRest(`ld_hospital_documents?facility_id=eq.${encodeURIComponent(facilityId)}&document_type=eq.registration&select=id&limit=1`);
      if (existing?.length) return A.json(res,409,{error:'A registration document is already on file. Contact support if it needs replacement.'});
    }
    const stored=await fetch(`${String(process.env.SUPABASE_URL).replace(/\/$/,'')}/storage/v1/object/authenticated/${HOSPITAL_BUCKET}/${encodeStoragePath(path)}`,{headers:{apikey:process.env.SUPABASE_SERVICE_ROLE_KEY,Authorization:`Bearer ${process.env.SUPABASE_SERVICE_ROLE_KEY}`}});
    if (!stored.ok) return A.json(res,400,{error:'The uploaded PDF could not be verified in private storage. Please upload it again.'});
    const bytes=Buffer.from(await stored.arrayBuffer());
    if (bytes.length !== size || bytes.length < 5 || bytes.subarray(0,5).toString('ascii') !== '%PDF-') return A.json(res,400,{error:'The selected file is not a valid PDF or its uploaded size does not match.'});
    const rows=await A.adminRest('ld_hospital_documents',{method:'POST',headers:{Prefer:'return=representation'},body:JSON.stringify({facility_id:facilityId,user_id:userId,document_type:type,storage_path:path,file_name:fileName,mime_type:mime,size_bytes:size,review_status:'pending'})});
    const document=Array.isArray(rows)?rows[0]:rows;
    await A.adminRest('ld_audit_logs',{method:'POST',headers:{Prefer:'return=minimal'},body:JSON.stringify({actor_id:userId,action:'hospital_verification_document_uploaded',entity_type:'hospital_document',entity_id:document?.id||null,details:{facility_id:facilityId,document_type:type,file_name:fileName}})}).catch(()=>{});
    return A.json(res,200,{ok:true,document});
  }
  if (operation === 'update-pending-profile') {
    if (!isHospital) return A.json(res,403,{error:'Hospital account access is required.'});
    const {facilityId,memberStatus,facility} = await membership();
    if (!['pending','active'].includes(memberStatus) || facility?.verification_status === 'verified' || ['rejected','suspended'].includes(facility?.verification_status)) return A.json(res,403,{error:'This facility cannot update its pending registration details in the current status.'});
    const patch={phone:cleanText(input.phone,40),contact_email:cleanText(input.contact_email,254).toLowerCase(),website_url:cleanText(input.website_url,500)||null,description:cleanText(input.description,1200)||null,updated_at:new Date().toISOString()};
    if (!patch.phone || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(patch.contact_email)) return A.json(res,400,{error:'Enter a valid public contact phone and email address.'});
    await A.adminRest(`ld_facilities?id=eq.${encodeURIComponent(facilityId)}`,{method:'PATCH',headers:{Prefer:'return=minimal'},body:JSON.stringify(patch)});
    return A.json(res,200,{ok:true});
  }
  if (operation === 'validate-facility') {
    if (!isAdmin) return A.json(res,403,{error:'Only a Super Admin can validate facility documents.'});
    const facilityId=cleanText(input.facility_id,80);
    if (!/^[0-9a-f-]{36}$/i.test(facilityId)) return A.json(res,400,{error:'Invalid facility reference.'});
    const rows=await A.adminRest(`ld_hospital_documents?facility_id=eq.${encodeURIComponent(facilityId)}&select=id,document_type,review_status&limit=100`);
    const usable=(rows||[]).filter(x=>x.review_status!=='rejected');
    if (!usable.some(x=>x.document_type==='registration') || !usable.some(x=>x.document_type==='license')) return A.json(res,409,{error:'A registration document and at least one valid licence document are required before approval.'});
    return A.json(res,200,{ok:true});
  }
  if (operation === 'review-facility') {
    if (!isAdmin) return A.json(res,403,{error:'Only a Super Admin can review hospital documents.'});
    const facilityId=cleanText(input.facility_id,80), decision=cleanText(input.decision,40), reason=cleanText(input.reason,1000);
    if (!/^[0-9a-f-]{36}$/i.test(facilityId) || !['verified','more_information_required','rejected'].includes(decision) || reason.length<3) return A.json(res,400,{error:'Choose a valid review decision and provide a reason.'});
    if (decision==='verified') {
      const documents=await A.adminRest(`ld_hospital_documents?facility_id=eq.${encodeURIComponent(facilityId)}&select=document_type,review_status&limit=100`);
      const usable=(documents||[]).filter(x=>x.review_status!=='rejected');
      if (!usable.some(x=>x.document_type==='registration') || !usable.some(x=>x.document_type==='license')) return A.json(res,409,{error:'A registration document and at least one valid licence document are required before approval.'});
    }
    const reviewStatus=decision==='verified'?'approved':decision==='rejected'?'rejected':'pending';
    await A.adminRest(`ld_hospital_documents?facility_id=eq.${encodeURIComponent(facilityId)}&review_status=eq.pending`,{method:'PATCH',headers:{Prefer:'return=minimal'},body:JSON.stringify({review_status:reviewStatus,review_reason:reason,reviewed_by:userId,reviewed_at:new Date().toISOString(),updated_at:new Date().toISOString()})});
    // Membership activation is deliberately owned by ld_admin_review_facility.
    // Do not activate every facility member here: the database RPC activates only
    // the registered owner and updates that owner's account status atomically.
    await A.adminRest('ld_audit_logs',{method:'POST',headers:{Prefer:'return=minimal'},body:JSON.stringify({actor_id:userId,action:'hospital_verification_documents_reviewed',entity_type:'hospital_facility',entity_id:facilityId,details:{decision,reason}})}).catch(()=>{});
    return A.json(res,200,{ok:true});
  }
  return A.json(res,400,{error:'Unknown hospital document operation.'});
}

function registrationText(value,max=300) { return cleanText(value,max); }
function registrationGender(value) {
  const v=registrationText(value,40).toLowerCase().replace(/[\s-]+/g,'_');
  return ['female','male','other','prefer_not_to_say'].includes(v)?v:'';
}
function registrationBlood(value) {
  const v=registrationText(value,20).replace(/−/g,'-').toUpperCase();
  if (!v) return null;
  return v==='UNKNOWN'?'unknown':v;
}
function registrationFacilityType(value) {
  const v=registrationText(value,60).toLowerCase().replace(/[_\s-]+/g,' ');
  return ({hospital:'hospital',clinic:'clinic','blood bank':'blood_bank','health centre':'health_centre','health center':'health_centre','other healthcare facility':'other',other:'other'})[v]||'';
}
function normalizeRegistration(role,raw) {
  if (!['patient','donor','hospital'].includes(role)) throw Object.assign(new Error('Choose a valid account type.'),{status:400});
  const first=registrationText(raw.first_name,100), last=registrationText(raw.last_name,100), phone=registrationText(raw.phone,40);
  const privacy=raw.privacy_consent===true || String(raw.privacy_consent)==='true';
  if (!first || !last || !phone || !privacy) throw Object.assign(new Error('Complete your name and phone number, and accept the privacy notice.'),{status:400});
  const data={first_name:first,last_name:last,full_name:`${first} ${last}`.trim(),phone,privacy_consent:true,newsletter_opt_in:raw.newsletter_opt_in===true||String(raw.newsletter_opt_in)==='true'};
  if (role==='patient' || role==='donor') {
    const dob=registrationText(raw.date_of_birth,10), gender=registrationGender(raw.gender), region=registrationText(raw.region,120), district=registrationText(raw.district,120), blood=registrationBlood(raw.blood_group);
    const parsed=new Date(`${dob}T00:00:00.000Z`);
    const ageCutoff=new Date(); ageCutoff.setUTCHours(0,0,0,0); ageCutoff.setUTCFullYear(ageCutoff.getUTCFullYear()-18);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(dob) || Number.isNaN(parsed.getTime()) || parsed.toISOString().slice(0,10)!==dob || parsed>ageCutoff || !gender || !region || !district) { const missing=[]; if(!/^\d{4}-\d{2}-\d{2}$/.test(dob)||Number.isNaN(parsed.getTime())||parsed.toISOString().slice(0,10)!==dob)missing.push('date_of_birth'); else if(parsed>ageCutoff)missing.push('minimum_age_18'); if(!gender)missing.push('gender'); if(!region)missing.push('region'); if(!district)missing.push('district'); console.warn('LIFEDROP registration details incomplete:',{role,missing}); throw Object.assign(new Error('Complete the required date of birth, gender and location details. Applicants must be at least 18 years old.'),{status:400}); }
    if (blood && !['A+','A-','B+','B-','AB+','AB-','O+','O-','unknown'].includes(blood)) throw Object.assign(new Error('Select a valid blood group.'),{status:400});
    Object.assign(data,{date_of_birth:dob,gender,region,district,blood_group:blood});
  }
  if (role==='donor') {
    const availability=registrationText(raw.availability,30), consent=raw.donor_contact_consent===true||String(raw.donor_contact_consent)==='true';
    if (!data.blood_group || !['available','not_now'].includes(availability) || !consent) throw Object.assign(new Error('Complete your blood group, donation availability and donor contact consent.'),{status:400});
    data.availability=availability; data.availability_status=availability==='available'?'available':'paused'; data.donor_contact_consent=true;
  }
  if (role==='hospital') {
    const facility=registrationText(raw.facility_name,180), type=registrationFacilityType(raw.facility_type), registration=registrationText(raw.facility_registration_number,120), representative=registrationText(raw.representative_name,180), title=registrationText(raw.representative_title,120), region=registrationText(raw.region,120), district=registrationText(raw.district,120), address=registrationText(raw.facility_address,500), consent=raw.facility_authority_consent===true||String(raw.facility_authority_consent)==='true';
    if (!facility||!type||!registration||!representative||!title||!region||!district||!address||!consent) throw Object.assign(new Error('Complete all required facility and authorized representative details.'),{status:400});
    Object.assign(data,{facility_name:facility,facility_type:type,facility_registration_number:registration,representative_name:representative,representative_title:title,region,district,facility_address:address,facility_authority_consent:true});
  }
  data.requested_role=role;
  return data;
}

async function refreshAuthTokens(refreshToken,expectedUserId) {
  const refreshed=await A.authFetch('token?grant_type=refresh_token',{method:'POST',body:JSON.stringify({refresh_token:refreshToken})});
  if (!refreshed?.access_token || !refreshed?.refresh_token || !refreshed?.user?.id || (expectedUserId && refreshed.user.id!==expectedUserId)) throw Object.assign(new Error('Your secure session could not be refreshed. Please sign in again.'),{status:401});
  return refreshed;
}

async function rotateSession(session,res) {
  const refreshed=await refreshAuthTokens(session.refreshToken,session.user.id);
  const sid=await A.saveSession(refreshed);
  A.issueCookie(res,sid);
  await A.deleteSession(session.sidHash).catch(()=>{});
  return refreshed;
}

function registrationIsComplete(user, profile) {
  if (user?.app_metadata?.role === 'admin') return true;
  const requestedRole = String(profile?.requested_role || '');
  const trustedRole = String(user?.app_metadata?.role || '');
  return profile?.registration_completed === true &&
    ['patient', 'donor', 'hospital'].includes(requestedRole) &&
    trustedRole === requestedRole;
}

async function completePublicRegistration(userId, role, profile) {
  try {
    return await A.adminRest('rpc/ld_complete_public_registration',{method:'POST',body:JSON.stringify({p_user_id:userId,p_role:role,p_payload:profile})});
  } catch (error) {
    // Keep the browser response generic, but retain the database rejection details in Vercel logs.
    console.error('LIFEDROP registration database RPC rejected:', { role, details:String(error?.message||error).slice(0,700) });
    throw error;
  }
}

async function completeVerifiedSignup(tokens) {
  const user=tokens?.user;
  if (!user?.id || !user?.email_confirmed_at) return tokens;
  const role=String(user.user_metadata?.requested_role||'');
  if (!['patient','donor','hospital'].includes(role)) throw Object.assign(new Error('The selected account type could not be verified.'),{status:400});
  const metadata=user.user_metadata||{}; const profile=normalizeRegistration(role,metadata.registration_profile&&typeof metadata.registration_profile==='object'?{...metadata,...metadata.registration_profile}:metadata);
  await completePublicRegistration(user.id,role,profile);
  const currentMeta=user.app_metadata||{};
  await A.adminAuthFetch(`admin/users/${user.id}`,{method:'PUT',body:JSON.stringify({app_metadata:{...currentMeta,role}})});
  // Refresh the JWT after the trusted role update so Postgres RLS sees the new claim immediately.
  return refreshAuthTokens(tokens.refresh_token,user.id);
}

module.exports = async function handler(req, res) {
  try {
    A.config();
    const action = String(req.query.action || '').toLowerCase();
    if (!A.sameOrigin(req)) return A.json(res, 403, { error:'Request origin could not be verified.' });

    if (action === 'session') {
      if (!A.method(req,res,['GET'])) return;
      const session = await A.getSession(req,res);
      const user=session?.user||null;
      if (!user) return A.json(res,200,{user:null,profile:null,registration_complete:false});
      const rows=await A.adminRest(`ld_profiles?id=eq.${encodeURIComponent(user.id)}&select=id,full_name,first_name,last_name,email,phone,requested_role,account_status,registration_completed,region,district&limit=1`);
      const profile=rows?.[0]||null;
      return A.json(res,200,{user,profile,registration_complete:registrationIsComplete(user,profile)});
    }

    // Bridge the HttpOnly server session to the browser Supabase client.
    // Tokens are returned only to same-origin authenticated requests and kept in JS memory.
    if (action === 'browser-session') {
      if (!A.method(req,res,['GET'])) return;
      const session = await A.getSession(req,res);
      if (!session?.user || !session.accessToken || !session.refreshToken) {
        return A.json(res,401,{error:'Your secure session has expired. Please sign in again.'});
      }
      return A.json(res,200,{user:session.user,access_token:session.accessToken,refresh_token:session.refreshToken,expires_at:session.accessExpiresAt});
    }

    if (action === 'google') {
      if (!A.method(req,res,['GET'])) return;
      const role = ['patient','donor'].includes(String(req.query.role)) ? String(req.query.role) : 'patient';
      const verifier = crypto.randomBytes(32).toString('base64url');
      const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
      const state = crypto.randomBytes(24).toString('base64url');
      const callbackUrl = new URL('/api/auth/callback', A.siteOrigin(req));
      // Keep our application state in redirect_to. Supabase owns the OAuth protocol
      // state parameter and may replace it while communicating with Google.
      callbackUrl.searchParams.set('oauth_state',state);
      const callback = callbackUrl.toString();
      A.setCookie(res,A.OAUTH_COOKIE,A.encrypt({verifier,state,role,callback}),600);
      const u = new URL(`${process.env.SUPABASE_URL.replace(/\/$/,'')}/auth/v1/authorize`);
      u.searchParams.set('provider','google'); u.searchParams.set('redirect_to',callback); u.searchParams.set('code_challenge',challenge); u.searchParams.set('code_challenge_method','s256');
      res.statusCode=302; res.setHeader('Location',u.toString()); return res.end();
    }

    if (action === 'callback') {
      if (!A.method(req,res,['GET'])) return;
      const packed=A.cookie(req,A.OAUTH_COOKIE);
      if (!packed || !req.query.code) { A.clearCookie(res,A.OAUTH_COOKIE); return A.json(res,400,{error:'Google sign-in could not be completed. Please start again.'}); }
      const oauth=A.decrypt(packed);
      if (req.query.oauth_state !== oauth.state) { A.clearCookie(res,A.OAUTH_COOKIE); return A.json(res,400,{error:'Google sign-in security check failed. Please start again.'}); }
      A.clearCookie(res,A.OAUTH_COOKIE);
      const tokens=await A.authFetch('token?grant_type=pkce',{method:'POST',body:JSON.stringify({auth_code:req.query.code,code_verifier:oauth.verifier})});
      const sid=await A.saveSession(tokens); A.issueCookie(res,sid);
      res.statusCode=302; res.setHeader('Location','/?oauth_onboarding=1'); return res.end();
    }

    if (action === 'hospital-documents') return await hospitalDocumentsAction(req,res);

    if (action === 'invitations') {
      if (!A.method(req,res,['GET'])) return;
      const session=await A.getSession(req,res);
      if (!session) return A.json(res,401,{error:'Please sign in as a Super Admin.'});
      if (session.user?.app_metadata?.role !== 'admin') return A.json(res,403,{error:'Super Admin permission is required.'});
      const rows=await A.adminRest('ld_admin_invitations?select=id,email,role,full_name,role_details,email_subject,email_message,button_text,redirect_to,language,status,auth_user_id,invited_by,last_error,created_at,sent_at,accepted_at&order=created_at.desc&limit=100');
      return A.json(res,200,rows||[]);
    }

    if (action === 'donor-preferences' && req.method === 'GET') {
      const session=await A.getSession(req,res);
      if (!session?.user?.id) return A.json(res,401,{error:'Please sign in to view donor preferences.'});
      const profileRows=await A.adminRest(`ld_profiles?id=eq.${encodeURIComponent(session.user.id)}&select=requested_role&limit=1`);
      const requestedRole=profileRows?.[0]?.requested_role;
      if (session.user?.app_metadata?.role !== 'donor' && requestedRole !== 'donor') return A.json(res,403,{error:'Donor account permission is required.'});
      const rows=await A.adminRest(`ld_donor_profiles?user_id=eq.${encodeURIComponent(session.user.id)}&select=*&limit=1`);
      return A.json(res,200,{profile:rows?.[0]||null});
    }

    if (!A.method(req,res,['POST'])) return;
    const input=await A.body(req);

    if (action === 'donor-preferences') {
      await A.rateLimit(req,'donor-preferences',30,3600);
      const session=await A.getSession(req,res);
      if (!session?.user?.id) return A.json(res,401,{error:'Please sign in to update donor preferences.'});
      const profileRows=await A.adminRest(`ld_profiles?id=eq.${encodeURIComponent(session.user.id)}&select=requested_role&limit=1`);
      if (session.user?.app_metadata?.role !== 'donor' && profileRows?.[0]?.requested_role !== 'donor') return A.json(res,403,{error:'Donor account permission is required.'});
      const availability=String(input.availability_status||'').trim().toLowerCase();
      const blood=String(input.blood_group||'unknown').trim();
      const region=String(input.region||'').trim();
      const district=String(input.district||'').trim().slice(0,120);
      const contactConsent=input.contact_consent===true;
      const allowedRegions=['Arusha','Dar es Salaam','Dodoma','Geita','Iringa','Kagera','Katavi','Kigoma','Kilimanjaro','Lindi','Manyara','Mara','Mbeya','Morogoro','Mtwara','Mwanza','Njombe','Pwani','Rukwa','Ruvuma','Shinyanga','Simiyu','Singida','Songwe','Tabora','Tanga','Zanzibar'];
      const allowedBlood=['A+','A-','B+','B-','AB+','AB-','O+','O-','unknown'];
      if (!['available','paused','unavailable'].includes(availability)) return A.json(res,400,{error:'Select a valid donation availability.'});
      if (!allowedBlood.includes(blood)) return A.json(res,400,{error:'Select a valid blood group.'});
      if (region && !allowedRegions.includes(region)) return A.json(res,400,{error:'Select a valid preferred region.'});
      const payload={user_id:session.user.id,availability_status:availability,blood_group:blood,region,district,contact_consent:contactConsent,updated_at:new Date().toISOString()};
      try {
        const existing=await A.adminRest(`ld_donor_profiles?user_id=eq.${encodeURIComponent(session.user.id)}&select=id&limit=1`);
        let rows;
        if (existing?.[0]?.id) {
          rows=await A.adminRest(`ld_donor_profiles?id=eq.${encodeURIComponent(existing[0].id)}&select=*`,{method:'PATCH',headers:{Prefer:'return=representation'},body:JSON.stringify(payload)});
        } else {
          rows=await A.adminRest('ld_donor_profiles?select=*',{method:'POST',headers:{Prefer:'return=representation'},body:JSON.stringify(payload)});
        }
        const profile=Array.isArray(rows)?rows[0]:null;
        if (!profile?.id) throw new Error('Supabase did not return the saved donor profile row.');
        return A.json(res,200,{ok:true,profile});
      } catch (error) {
        console.error('LIFEDROP donor preferences persistence failed:',{user_id:session.user.id,status:error?.status||null,detail:String(error?.message||error).slice(0,500)});
        return A.json(res,500,{error:'Donor preferences could not be saved. Please try again. If the problem continues, contact support.'});
      }
    }

    if (action === 'profile-update') {
      await A.rateLimit(req,'profile-update',20,3600);
      const session=await A.getSession(req,res);
      if (!session?.user?.id) return A.json(res,401,{error:'Please sign in to update your profile.'});
      const fullName=cleanText(input.full_name,180);
      const phone=cleanText(input.phone,40);
      const region=cleanText(input.region,120);
      const district=cleanText(input.district,120);
      const allowedRegions=['Arusha','Dar es Salaam','Dodoma','Geita','Iringa','Kagera','Katavi','Kigoma','Kilimanjaro','Lindi','Manyara','Mara','Mbeya','Morogoro','Mtwara','Mwanza','Njombe','Pwani','Rukwa','Ruvuma','Shinyanga','Simiyu','Singida','Songwe','Tabora','Tanga','Zanzibar'];
      if(fullName.length<2||!phone||!allowedRegions.includes(region)||!district) return A.json(res,400,{error:'Complete your full name, mobile phone, a valid region and district / city.'});
      const nameParts=fullName.split(/\s+/);
      const firstName=nameParts.shift()||'';
      const lastName=nameParts.join(' ');
      const profileRows=await A.adminRest(
        'ld_profiles?id=eq.'+encodeURIComponent(session.user.id)+'&select=id,full_name,first_name,last_name,email,phone,region,district,requested_role,account_status,registration_completed',
        {method:'PATCH',headers:{Prefer:'return=representation'},body:JSON.stringify({full_name:fullName,first_name:firstName,last_name:lastName,phone,region,district})}
      );
      const profile=Array.isArray(profileRows)?profileRows[0]:null;
      if(!profile?.id) return A.json(res,409,{error:'Your profile record could not be updated. Please contact LIFEDROP support.'});
      const metadata={...(session.user.user_metadata||{}),full_name:fullName,first_name:firstName,last_name:lastName,phone,region,district};
      const updatedUser=await A.adminAuthFetch('admin/users/'+encodeURIComponent(session.user.id),{method:'PUT',body:JSON.stringify({user_metadata:metadata})});
      return A.json(res,200,{ok:true,profile,user:updatedUser.user||updatedUser});
    }

    if (action === 'invite') {
      await A.rateLimit(req,'admin-invite',10,3600);
      const session=await A.getSession(req,res);
      if (!session) return A.json(res,401,{error:'Please sign in as a Super Admin.'});
      if (session.user?.app_metadata?.role !== 'admin') return A.json(res,403,{error:'Super Admin permission is required.'});
      const email=String(input.email||'').trim().toLowerCase();
      const role=String(input.role||'');
      const fullName=String(input.full_name||'').trim();
      const details=input.role_details && typeof input.role_details==='object' ? input.role_details : {};
      const language=input.language==='sw'?'sw':'en';
      const subject=String(input.invitation_subject||'').trim().slice(0,160);
      const message=String(input.invitation_message||'').trim().slice(0,1200);
      const buttonText=String(input.button_text||'').trim().slice(0,48);
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length>254) return A.json(res,400,{error:'Enter a valid invitation email address.'});
      if (!['donor','hospital'].includes(role)) return A.json(res,400,{error:'Only Donor and Hospital invitations are permitted. Admin and Patient invitations are disabled.'});
      if (fullName.length<2 || !subject || !message || !buttonText) return A.json(res,400,{error:'Complete the recipient name, email subject, invitation message and button text.'});
      if (role==='donor') {
        const gender=String(details.gender||'');
        if (!details.phone || !/^\d{4}-\d{2}-\d{2}$/.test(String(details.date_of_birth||'')) || !['female','male','other','prefer_not_to_say'].includes(gender) || !details.region || !details.district) return A.json(res,400,{error:'Complete all required Donor details: phone, date of birth, gender, region and district.'});
        if (details.date_of_birth >= new Date().toISOString().slice(0,10)) return A.json(res,400,{error:'The donor date of birth must be in the past.'});
        if (details.blood_group && !['A+','A-','B+','B-','AB+','AB-','O+','O-','unknown'].includes(String(details.blood_group))) return A.json(res,400,{error:'Select a valid blood group or leave it unknown.'});
      }
      if (role==='hospital') {
        if (!details.facility_name || !['hospital','clinic','blood_bank','health_centre','other'].includes(String(details.facility_type||'')) || !details.registration_number || !details.representative_title || !details.phone || !details.region || !details.district || !details.address) return A.json(res,400,{error:'Complete all required Hospital details: facility name/type, registration number, representative title, phone, region, district and address.'});
      }
      const origin=A.siteOrigin(req);
      let destination;
      try { destination=new URL(String(input.button_link||'/'),origin); } catch { return A.json(res,400,{error:'Enter a valid LIFEDROP destination link.'}); }
      if (destination.origin!==origin || !['https:','http:'].includes(destination.protocol) || destination.username || destination.password || destination.pathname.startsWith('/api/auth/')) return A.json(res,400,{error:'The button destination must be a safe page on the official LIFEDROP website.'});
      destination.hash='';
      const existing=await A.adminRest(`ld_admin_invitations?select=id,status&email=eq.${encodeURIComponent(email)}&status=in.(sending,sent)&limit=1`);
      if (existing?.length) return A.json(res,409,{error:'An invitation for this email is already pending. Check Invitation history before sending another.'});
      const created=await A.adminRest('ld_admin_invitations',{method:'POST',headers:{Prefer:'return=representation'},body:JSON.stringify({email,role,full_name:fullName,role_details:details,email_subject:subject,email_message:message,button_text:buttonText,redirect_to:destination.toString(),language,status:'sending',invited_by:session.user.id})});
      const invitation=Array.isArray(created)?created[0]:created;
      if (!invitation?.id) return A.json(res,500,{error:'The invitation record could not be created.'});
      destination.searchParams.set('ld_invite',invitation.id);
      const authData={requested_role:role,full_name:fullName,invitation_id:invitation.id,invitation_subject:subject,invitation_message:message,invitation_button_text:buttonText,invitation_language:language};
      if (role==='donor') Object.assign(authData,{phone:String(details.phone),date_of_birth:String(details.date_of_birth),gender:String(details.gender),blood_group:String(details.blood_group||'unknown'),region:String(details.region),district:String(details.district)});
      else Object.assign(authData,{facility_name:String(details.facility_name),facility_type:String(details.facility_type),registration_number:String(details.registration_number),representative_title:String(details.representative_title),phone:String(details.phone),region:String(details.region),district:String(details.district),address:String(details.address)});
      try {
        const invited=await A.adminAuthFetch(`invite?redirect_to=${encodeURIComponent(destination.toString())}`,{method:'POST',body:JSON.stringify({email,data:authData})});
        const invitedUser=invited.user||invited;
        await A.adminRest(`ld_admin_invitations?id=eq.${invitation.id}`,{method:'PATCH',headers:{Prefer:'return=minimal'},body:JSON.stringify({status:'sent',auth_user_id:invitedUser.id||null,sent_at:new Date().toISOString(),updated_at:new Date().toISOString(),redirect_to:destination.toString(),last_error:null})});
        await A.adminRest('ld_audit_logs',{method:'POST',headers:{Prefer:'return=minimal'},body:JSON.stringify({actor_id:session.user.id,action:'user_invitation_sent',entity_type:'admin_invitation',entity_id:invitation.id,details:{email,role}})});
        return A.json(res,200,{ok:true,invitation:{id:invitation.id,email,role,status:'sent'}});
      } catch (error) {
        await A.adminRest(`ld_admin_invitations?id=eq.${invitation.id}`,{method:'PATCH',headers:{Prefer:'return=minimal'},body:JSON.stringify({status:'failed',last_error:String(error.message||'Invitation delivery failed.').slice(0,500),updated_at:new Date().toISOString()})});
        throw error;
      }
    }

    if (action === 'invite-accept') {
      const invitationId=String(input.invitation_id||'');
      const accessToken=String(input.access_token||'');
      const refreshToken=String(input.refresh_token||'');
      if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(invitationId) || accessToken.length<40 || refreshToken.length<20) return A.json(res,400,{error:'The invitation verification link is incomplete or invalid. Please request a new invitation.'});
      const verifiedUser=await A.authFetch('user',{headers:{Authorization:`Bearer ${accessToken}`}});
      if (!verifiedUser?.id || !verifiedUser.email) return A.json(res,401,{error:'Supabase could not verify this invitation session.'});
      const rows=await A.adminRest(`ld_admin_invitations?id=eq.${invitationId}&select=*&limit=1`);
      const invitation=rows?.[0];
      if (!invitation || !['sent','accepted'].includes(invitation.status)) return A.json(res,404,{error:'This invitation is not active. Contact LIFEDROP administration.'});
      if (String(invitation.email).toLowerCase()!==String(verifiedUser.email).toLowerCase()) return A.json(res,403,{error:'The verified email address does not match this invitation.'});
      if (invitation.auth_user_id && invitation.auth_user_id!==verifiedUser.id) return A.json(res,403,{error:'This invitation belongs to a different account.'});
      if (!['donor','hospital'].includes(invitation.role)) return A.json(res,403,{error:'This invitation role is not permitted.'});
      // Provision the invited account and its facility membership before granting
      // the trusted role claim. This preserves the original least-privilege order.
      await A.adminRest('rpc/ld_provision_invited_account',{method:'POST',body:JSON.stringify({p_invitation_id:invitation.id,p_user_id:verifiedUser.id})});
      const currentMeta=verifiedUser.app_metadata||{};
      await A.adminAuthFetch(`admin/users/${verifiedUser.id}`,{method:'PUT',body:JSON.stringify({app_metadata:{...currentMeta,role:invitation.role}})});
      const tokens=await refreshAuthTokens(refreshToken,verifiedUser.id);
      const sid=await A.saveSession(tokens); A.issueCookie(res,sid);
      return A.json(res,200,{ok:true,user:tokens.user,role:invitation.role});
    }

    if (action === 'complete-registration') {
      await A.rateLimit(req,'complete-registration',8,3600);
      const session=await A.getSession(req,res);
      if (!session) return A.json(res,401,{error:'Your sign-in session has expired. Please sign in again.'});
      if (!session.user?.email || !session.user?.email_confirmed_at) return A.json(res,403,{error:'Verify your email address before completing registration.'});
      if (session.user.app_metadata?.role==='admin') return A.json(res,403,{error:'A Super Admin account cannot change its role through public registration.'});
      const role=String(input.role||'');
      const profile=normalizeRegistration(role,input.profile&&typeof input.profile==='object'?input.profile:{});
      const existing=await A.adminRest(`ld_profiles?id=eq.${encodeURIComponent(session.user.id)}&select=requested_role,registration_completed,account_status&limit=1`);
      const row=existing?.[0];
      if (!row) return A.json(res,409,{error:'Your account profile is not ready yet. Please sign in again.'});
      if (row.registration_completed===true && row.requested_role && row.requested_role!==role) return A.json(res,409,{error:'This account has already completed registration with a different role.'});
      if (row.registration_completed===true && session.user.app_metadata?.role===role) {
        const refreshed=await rotateSession(session,res);
        return A.json(res,200,{ok:true,user:refreshed.user,role,account_status:row.account_status});
      }
      await completePublicRegistration(session.user.id,role,profile);
      const currentMeta=session.user.app_metadata||{};
      await A.adminAuthFetch(`admin/users/${session.user.id}`,{method:'PUT',body:JSON.stringify({app_metadata:{...currentMeta,role}})});
      const refreshed=await rotateSession(session,res);
      return A.json(res,200,{ok:true,user:refreshed.user,role,account_status:role==='hospital'?'pending':'active'});
    }

    if (action === 'login') {
      await A.rateLimit(req,'login',10,900);
      const email=String(input.email||'').trim().toLowerCase(), password=String(input.password||'');
      if (!email || !password) return A.json(res,400,{error:'Enter your email and password.'});
      const tokens=await A.authFetch('token?grant_type=password',{method:'POST',body:JSON.stringify({email,password})});
      const profileRows=await A.adminRest(`ld_profiles?id=eq.${encodeURIComponent(tokens.user.id)}&select=id,full_name,first_name,last_name,email,phone,requested_role,account_status,registration_completed,region,district&limit=1`);
      const profile=profileRows?.[0]||null;
      const registrationComplete=registrationIsComplete(tokens.user,profile);
      const sid=await A.saveSession(tokens); A.issueCookie(res,sid);
      return A.json(res,200,{user:tokens.user,profile,registration_complete:registrationComplete});
    }

    if (action === 'signup') {
      await A.rateLimit(req,'signup',5,3600);
      const email=String(input.email||'').trim().toLowerCase(), password=String(input.password||'');
      const raw=input.profile && typeof input.profile==='object' ? input.profile : {};
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length>254) return A.json(res,400,{error:'Enter a valid email address.'});
      if (password.length<12 || !/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password) || !/[^A-Za-z0-9]/.test(password)) return A.json(res,400,{error:'Password must meet every listed security requirement.'});
      const role=String(raw.requested_role||'');
      const profile=normalizeRegistration(role,raw);
      const result=await A.authFetch('signup',{method:'POST',body:JSON.stringify({email,password,data:{...profile,registration_profile:profile}})});
      const completed=result.access_token&&result.user?.email_confirmed_at ? await completeVerifiedSignup(result) : result;
      const user=completed.user||result.user||null;
      if (completed.access_token && user) {
        const sid=await A.saveSession({...completed,user}); A.issueCookie(res,sid);
      }
      return A.json(res,200,{user,verification_required:!completed.access_token});
    }

    if (action === 'verify') {
      await A.rateLimit(req,'verify',10,900);
      const email=String(input.email||'').trim().toLowerCase(), token=String(input.token||'').trim(), type=String(input.type||'');
      if (!email || !/^\d{6,8}$/.test(token) || !['signup','recovery'].includes(type)) return A.json(res,400,{error:'Enter the valid email verification code.'});
      const tokens=await A.authFetch('verify',{method:'POST',body:JSON.stringify({email,token,type})});
      const completed=tokens.access_token&&tokens.user&&type==='signup' ? await completeVerifiedSignup(tokens) : tokens;
      const user=completed.user||tokens.user||null;
      if (completed.access_token && user) {
        const sid=await A.saveSession({...completed,user}); A.issueCookie(res,sid);
      }
      return A.json(res,200,{user,recovery:type==='recovery'});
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
      let session=null;
      try { session=await A.getSession(req,res); } catch (error) { console.warn('LIFEDROP logout session lookup failed:',String(error?.message||error).slice(0,240)); }
      if(session) {
        try { await A.authFetch('logout',{method:'POST',headers:{Authorization:`Bearer ${session.accessToken}`},body:'{}'}); }
        catch (error) { console.warn('LIFEDROP remote token revocation failed:',String(error?.message||error).slice(0,240)); }
        try { await A.deleteSession(session.sidHash); }
        catch (error) { console.warn('LIFEDROP server session cleanup failed:',String(error?.message||error).slice(0,240)); }
      }
      A.clearSessionCookie(res);
      return A.json(res,200,{ok:true,server_session_cleared:true});
    }

    return A.json(res,404,{error:'Unknown authentication action.'});
  } catch(e) { A.handleError(res,e); }
};
