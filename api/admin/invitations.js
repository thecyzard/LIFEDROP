const A = require('../auth/_lib');

function clean(value, max=180) {
  return String(value ?? '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g,'').trim().slice(0,max);
}
function safeDestination(value, appUrl) {
  const raw=clean(value,1000) || '/';
  try {
    const base=new URL(appUrl);
    const target=new URL(raw,base);
    if (!['https:','http:'].includes(target.protocol) || target.username || target.password) return null;
    if (!target.hostname || /[\\\r\n]/.test(target.pathname)) return null;
    return target.href.length<=1000 ? target.href : null;
  } catch { return null; }
}
function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
}
function escapeFilter(value) { return encodeURIComponent(value).replace(/%2E/gi,'.'); }

module.exports = async function handler(req,res) {
  try {
    A.config();
    if (!A.sameOrigin(req)) return A.json(res,403,{error:'Request origin could not be verified.'});
    if (!A.method(req,res,['GET','POST'])) return;
    const session=await A.getSession(req,res);
    if (!session?.user || session.user.app_metadata?.role !== 'admin') return A.json(res,403,{error:'Only an authorized LIFEDROP administrator can manage invitations.'});

    if (req.method==='GET') {
      const rows=await A.adminRest('ld_admin_invitations?select=id,email,role,full_name,facility_name,email_subject,button_text,redirect_path,status,created_at,accepted_at&order=created_at.desc&limit=100');
      return A.json(res,200,{invitations:rows||[]});
    }

    await A.rateLimit(req,'admin-invite',12,3600);
    const input=await A.body(req);
    const email=clean(input.email,254).toLowerCase();
    const role=clean(input.role,20).toLowerCase();
    const language=input.language==='sw'?'sw':'en';
    const buttonText=clean(input.button_text,48) || (language==='sw'?'Kubali mwaliko':'Accept invitation');
    const subject=clean(input.subject,120).replace(/[\r\n]+/g,' ') || (language==='sw'?'Umealikwa kujiunga na LIFEDROP':'You are invited to join LIFEDROP');
    const message=clean(input.message,600);
    const appUrl=(process.env.APP_URL || `${req.headers['x-forwarded-proto']||'https'}://${req.headers.host}`).replace(/\/$/,'');
    const redirectPath=safeDestination(input.redirect_path,appUrl);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return A.json(res,400,{error:'Enter a valid recipient email address.'});
    if (!['donor','hospital'].includes(role)) return A.json(res,400,{error:'Only donor and hospital invitations are allowed. Patient registration remains public and Admin access cannot be granted through invitations.'});
    if (!redirectPath) return A.json(res,400,{error:'Enter a valid HTTP or HTTPS destination URL or page path.'});

    const profile={
      first_name:clean(input.first_name,80),last_name:clean(input.last_name,80),
      full_name:clean(`${input.first_name||''} ${input.last_name||''}`,160),
      phone:clean(input.phone,32),region:clean(input.region,100),district:clean(input.district,100),
      facility_name:clean(input.facility_name,180),facility_type:clean(input.facility_type,80),
      registration_number:clean(input.registration_number,100),representative_name:clean(input.representative_name,160),
      job_title:clean(input.job_title,100),facility_address:clean(input.facility_address,250)
    };
    if (role==='donor' && (!profile.first_name || !profile.last_name || !profile.phone || !profile.region || !profile.district)) return A.json(res,400,{error:'For a donor invitation, complete first name, last name, mobile phone, region and district.'});
    if (role==='hospital' && (!profile.facility_name || !profile.facility_type || !profile.registration_number || !profile.representative_name || !profile.job_title || !profile.phone || !profile.region || !profile.district || !profile.facility_address)) return A.json(res,400,{error:'Complete all required hospital and authorized representative details.'});

    const existing=await A.adminRest(`ld_admin_invitations?email=eq.${escapeFilter(email)}&status=in.(creating,pending)&select=id&limit=1`);
    if (existing?.length) return A.json(res,409,{error:'A pending invitation already exists for this email address. Check invitation history before sending another.'});

    const greetingName=role==='hospital'?profile.representative_name:profile.first_name;
    if (role==='hospital') profile.full_name=profile.representative_name;
    const metadata={
      ...profile,
      first_name:greetingName,
      requested_role:role,
      invitation_role:role,
      invitation_source:'admin',
      invitation_language:language,
      invitation_subject:subject,
      invitation_button_text:escapeHtml(buttonText),
      invitation_message_html:escapeHtml(message),
      invitation_email_first_name:escapeHtml(greetingName),
      invitation_email_facility_name:escapeHtml(profile.facility_name),
      invitation_redirect_path:redirectPath,
      invited_by:session.user.id
    };
    // Match the exact metadata keys consumed by ld_handle_new_user() in V14.
    if(role==='hospital'){
      metadata.facility_registration_number=profile.registration_number;
      metadata.representative_title=profile.job_title;
    }
    const record={
      email,role,full_name:profile.full_name||profile.representative_name,
      facility_name:profile.facility_name||null,phone:profile.phone||null,
      region:profile.region||null,district:profile.district||null,
      invited_by:session.user.id,email_subject:subject,invitation_message:message,
      button_text:buttonText,redirect_path:redirectPath,language,status:'creating'
    };
    const inserted=await A.adminRest('ld_admin_invitations',{method:'POST',headers:{Prefer:'return=representation'},body:JSON.stringify(record)});
    const invitation=Array.isArray(inserted)?inserted[0]:inserted;
    if(!invitation?.id) throw new Error('The invitation record could not be created.');

    try {
      const invite=await A.adminAuthFetch(`invite?redirect_to=${encodeURIComponent(appUrl+'/')}`,{method:'POST',body:JSON.stringify({email,data:metadata})});
      if (!invite.user?.id) throw new Error('Supabase did not return the invited account.');
      await A.adminAuthFetch(`admin/users/${encodeURIComponent(invite.user.id)}`,{method:'PUT',body:JSON.stringify({app_metadata:{...(invite.user.app_metadata||{}),role}})});
      if(role==='donor'){
        await A.adminRest('ld_donor_profiles?on_conflict=user_id',{method:'POST',headers:{Prefer:'resolution=merge-duplicates,return=minimal'},body:JSON.stringify({user_id:invite.user.id,region:profile.region,district:profile.district,availability_status:'paused',contact_consent:false})});
      }
      await A.adminRest(`ld_admin_invitations?id=eq.${encodeURIComponent(invitation.id)}`,{method:'PATCH',headers:{Prefer:'return=minimal'},body:JSON.stringify({status:'pending',auth_user_id:invite.user.id})});
      await A.adminRest('ld_audit_logs',{method:'POST',headers:{Prefer:'return=minimal'},body:JSON.stringify({actor_id:session.user.id,action:'user_invitation_sent',entity_type:'admin_invitation',entity_id:invitation.id,details:{email,role,language,button_text:buttonText,redirect_path:redirectPath}})}).catch(error=>console.warn('LIFEDROP invitation audit log:',error.message));
      return A.json(res,200,{ok:true,id:invitation.id,email,role,button_text:buttonText,redirect_path:redirectPath});
    } catch (error) {
      await A.adminRest(`ld_admin_invitations?id=eq.${encodeURIComponent(invitation.id)}`,{method:'PATCH',headers:{Prefer:'return=minimal'},body:JSON.stringify({status:'failed',last_error:clean(error.message,300)})}).catch(()=>{});
      throw error;
    }
  } catch(e) { A.handleError(res,e); }
};
