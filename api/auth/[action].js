
const crypto = require('node:crypto');
const A = require('./_lib');

module.exports = async function handler(req, res) {
  try {
    A.config();

    const action = String(req.query.action || '').toLowerCase();

    if (!A.sameOrigin(req)) {
      return A.json(res, 403, {
        error: 'Request origin could not be verified.'
      });
    }

    // ---------------------------------------------------------
    // SESSION
    // ---------------------------------------------------------
    if (action === 'session') {
      if (!A.method(req, res, ['GET'])) return;

      const session = await A.getSession(req, res);

      return A.json(res, 200, {
        user: session?.user || null
      });
    }

    // ---------------------------------------------------------
    // GOOGLE OAUTH START
    // ---------------------------------------------------------
    if (action === 'google') {
      if (!A.method(req, res, ['GET'])) return;

      const role = ['patient', 'donor'].includes(String(req.query.role))
        ? String(req.query.role)
        : 'patient';

      const verifier = crypto.randomBytes(32).toString('base64url');
      const challenge = crypto
        .createHash('sha256')
        .update(verifier)
        .digest('base64url');

      const state = crypto.randomBytes(24).toString('base64url');

      const callbackUrl = new URL(
        '/api/auth/callback',
        A.siteOrigin(req)
      );

      callbackUrl.searchParams.set('oauth_state', state);

      const callback = callbackUrl.toString();

      A.setCookie(
        res,
        A.OAUTH_COOKIE,
        A.encrypt({ verifier, state, role, callback }),
        600
      );

      const u = new URL(
        `${process.env.SUPABASE_URL.replace(/\/$/, '')}/auth/v1/authorize`
      );

      u.searchParams.set('provider', 'google');
      u.searchParams.set('redirect_to', callback);
      u.searchParams.set('code_challenge', challenge);
      u.searchParams.set('code_challenge_method', 's256');

      res.statusCode = 302;
      res.setHeader('Location', u.toString());

      return res.end();
    }

    // ---------------------------------------------------------
    // GOOGLE OAUTH CALLBACK
    // ---------------------------------------------------------
    if (action === 'callback') {
      if (!A.method(req, res, ['GET'])) return;

      const packed = A.cookie(req, A.OAUTH_COOKIE);

      if (!packed || !req.query.code) {
        A.clearCookie(res, A.OAUTH_COOKIE);

        return A.json(res, 400, {
          error: 'Google sign-in could not be completed. Please start again.'
        });
      }

      const oauth = A.decrypt(packed);

      if (req.query.oauth_state !== oauth.state) {
        A.clearCookie(res, A.OAUTH_COOKIE);

        return A.json(res, 400, {
          error: 'Google sign-in security check failed. Please start again.'
        });
      }

      A.clearCookie(res, A.OAUTH_COOKIE);

      const tokens = await A.authFetch(
        'token?grant_type=pkce',
        {
          method: 'POST',
          body: JSON.stringify({
            auth_code: req.query.code,
            code_verifier: oauth.verifier
          })
        }
      );

      const sid = await A.saveSession(tokens);

      A.issueCookie(res, sid);

      res.statusCode = 302;
      res.setHeader(
        'Location',
        `/?oauth_role=${encodeURIComponent(oauth.role)}`
      );

      return res.end();
    }

    // ---------------------------------------------------------
    // INVITATION HISTORY
    // ---------------------------------------------------------
    if (action === 'invitations') {
      if (!A.method(req, res, ['GET'])) return;

      const session = await A.getSession(req, res);

      if (!session) {
        return A.json(res, 401, {
          error: 'Please sign in as a Super Admin.'
        });
      }

      if (session.user?.app_metadata?.role !== 'admin') {
        return A.json(res, 403, {
          error: 'Super Admin permission is required.'
        });
      }

      const rows = await A.adminRest(
        'ld_admin_invitations?select=id,email,role,full_name,role_details,email_subject,email_message,button_text,redirect_to,language,status,auth_user_id,invited_by,last_error,created_at,sent_at,accepted_at&order=created_at.desc&limit=100'
      );

      return A.json(res, 200, rows || []);
    }

    // All remaining actions require POST.
    if (!A.method(req, res, ['POST'])) return;

    const input = await A.body(req);

    // ---------------------------------------------------------
    // SEND INVITATION
    // ---------------------------------------------------------
    if (action === 'invite') {
      await A.rateLimit(req, 'admin-invite', 10, 3600);

      const session = await A.getSession(req, res);

      if (!session) {
        return A.json(res, 401, {
          error: 'Please sign in as a Super Admin.'
        });
      }

      if (session.user?.app_metadata?.role !== 'admin') {
        return A.json(res, 403, {
          error: 'Super Admin permission is required.'
        });
      }

      const email = String(input.email || '').trim().toLowerCase();
      const role = String(input.role || '');
      const fullName = String(input.full_name || '').trim();

      const details =
        input.role_details && typeof input.role_details === 'object'
          ? input.role_details
          : {};

      const language = input.language === 'sw' ? 'sw' : 'en';

      const subject = String(input.invitation_subject || '')
        .trim()
        .slice(0, 160);

      const message = String(input.invitation_message || '')
        .trim()
        .slice(0, 1200);

      const buttonText = String(input.button_text || '')
        .trim()
        .slice(0, 48);

      if (
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        email.length > 254
      ) {
        return A.json(res, 400, {
          error: 'Enter a valid invitation email address.'
        });
      }

      if (!['donor', 'hospital'].includes(role)) {
        return A.json(res, 400, {
          error: 'Only Donor and Hospital invitations are permitted. Admin and Patient invitations are disabled.'
        });
      }

      if (
        fullName.length < 2 ||
        !subject ||
        !message ||
        !buttonText
      ) {
        return A.json(res, 400, {
          error: 'Complete the recipient name, email subject, invitation message and button text.'
        });
      }

      if (role === 'donor') {
        const gender = String(details.gender || '');

        if (
          !details.phone ||
          !/^\d{4}-\d{2}-\d{2}$/.test(
            String(details.date_of_birth || '')
          ) ||
          ![
            'female',
            'male',
            'other',
            'prefer_not_to_say'
          ].includes(gender) ||
          !details.region ||
          !details.district
        ) {
          return A.json(res, 400, {
            error: 'Complete all required Donor details: phone, date of birth, gender, region and district.'
          });
        }

        if (
          details.date_of_birth >=
          new Date().toISOString().slice(0, 10)
        ) {
          return A.json(res, 400, {
            error: 'The donor date of birth must be in the past.'
          });
        }

        if (
          details.blood_group &&
          ![
            'A+', 'A-', 'B+', 'B-',
            'AB+', 'AB-', 'O+', 'O-', 'unknown'
          ].includes(String(details.blood_group))
        ) {
          return A.json(res, 400, {
            error: 'Select a valid blood group or leave it unknown.'
          });
        }
      }

      if (role === 'hospital') {
        if (
          !details.facility_name ||
          ![
            'hospital',
            'clinic',
            'blood_bank',
            'health_centre',
            'other'
          ].includes(String(details.facility_type || '')) ||
          !details.registration_number ||
          !details.representative_title ||
          !details.phone ||
          !details.region ||
          !details.district ||
          !details.address
        ) {
          return A.json(res, 400, {
            error: 'Complete all required Hospital details: facility name/type, registration number, representative title, phone, region, district and address.'
          });
        }
      }

      const origin = A.siteOrigin(req);

      let destination;

      try {
        destination = new URL(
          String(input.button_link || '/'),
          origin
        );
      } catch {
        return A.json(res, 400, {
          error: 'Enter a valid LIFEDROP destination link.'
        });
      }

      if (
        destination.origin !== origin ||
        !['https:', 'http:'].includes(destination.protocol) ||
        destination.username ||
        destination.password ||
        destination.pathname.startsWith('/api/auth/')
      ) {
        return A.json(res, 400, {
          error: 'The button destination must be a safe page on the official LIFEDROP website.'
        });
      }

      destination.hash = '';

      const existing = await A.adminRest(
        `ld_admin_invitations?select=id,status&email=eq.${encodeURIComponent(email)}&status=in.(sending,sent)&limit=1`
      );

      if (existing?.length) {
        return A.json(res, 409, {
          error: 'An invitation for this email is already pending. Check Invitation history before sending another.'
        });
      }

      const created = await A.adminRest(
        'ld_admin_invitations',
        {
          method: 'POST',
          headers: {
            Prefer: 'return=representation'
          },
          body: JSON.stringify({
            email,
            role,
            full_name: fullName,
            role_details: details,
            email_subject: subject,
            email_message: message,
            invitation_message: message,
            button_text: buttonText,
            redirect_to: destination.toString(),
            redirect_path: destination.pathname,
            language,
            status: 'sending',
            invited_by: session.user.id
          })
        }
      );

      const invitation = Array.isArray(created)
        ? created[0]
        : created;

      if (!invitation?.id) {
        return A.json(res, 500, {
          error: 'The invitation record could not be created.'
        });
      }

      destination.searchParams.set('ld_invite', invitation.id);

      const authData = {
        requested_role: role,
        full_name: fullName,
        invitation_id: invitation.id,
        invitation_subject: subject,
        invitation_message: message,
        invitation_button_text: buttonText,
        invitation_language: language
      };

      if (role === 'donor') {
        Object.assign(authData, {
          phone: String(details.phone),
          date_of_birth: String(details.date_of_birth),
          gender: String(details.gender),
          blood_group: String(details.blood_group || 'unknown'),
          region: String(details.region),
          district: String(details.district)
        });
      } else {
        Object.assign(authData, {
          facility_name: String(details.facility_name),
          facility_type: String(details.facility_type),
          registration_number: String(details.registration_number),
          representative_title: String(details.representative_title),
          phone: String(details.phone),
          region: String(details.region),
          district: String(details.district),
          address: String(details.address)
        });
      }

      try {
        const invited = await A.adminAuthFetch(
          `invite?redirect_to=${encodeURIComponent(destination.toString())}`,
          {
            method: 'POST',
            body: JSON.stringify({
              email,
              data: authData
            })
          }
        );

        const invitedUser = invited.user || invited;

        await A.adminRest(
          `ld_admin_invitations?id=eq.${invitation.id}`,
          {
            method: 'PATCH',
            headers: {
              Prefer: 'return=minimal'
            },
            body: JSON.stringify({
              status: 'sent',
              auth_user_id: invitedUser.id || null,
              sent_at: new Date().toISOString(),
              updated_at: new Date().toISOString(),
              redirect_to: destination.toString(),
              redirect_path: destination.pathname,
              last_error: null
            })
          }
        );

        await A.adminRest(
          'ld_audit_logs',
          {
            method: 'POST',
            headers: {
              Prefer: 'return=minimal'
            },
            body: JSON.stringify({
              actor_id: session.user.id,
              action: 'user_invitation_sent',
              entity_type: 'admin_invitation',
              entity_id: invitation.id,
              details: {
                email,
                role
              }
            })
          }
        );

        return A.json(res, 200, {
          ok: true,
          invitation: {
            id: invitation.id,
            email,
            role,
            status: 'sent'
          }
        });
      } catch (error) {
        await A.adminRest(
          `ld_admin_invitations?id=eq.${invitation.id}`,
          {
            method: 'PATCH',
            headers: {
              Prefer: 'return=minimal'
            },
            body: JSON.stringify({
              status: 'failed',
              last_error: String(
                error.message || 'Invitation delivery failed.'
              ).slice(0, 500),
              updated_at: new Date().toISOString()
            })
          }
        );

        throw error;
      }
    }

    // ---------------------------------------------------------
    // ACCEPT INVITATION
    // Provision FIRST, assign trusted role AFTER success.
    // ---------------------------------------------------------
    if (action === 'invite-accept') {
      const invitationId = String(input.invitation_id || '').trim();
      const accessToken = String(input.access_token || '').trim();
      const refreshToken = String(input.refresh_token || '').trim();

      if (
        !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(invitationId) ||
        accessToken.length < 40 ||
        refreshToken.length < 20
      ) {
        return A.json(res, 400, {
          error: 'The invitation verification link is incomplete or invalid. Please request a new invitation.'
        });
      }

      const verifiedUser = await A.authFetch(
        'user',
        {
          headers: {
            Authorization: `Bearer ${accessToken}`
          }
        }
      );

      if (!verifiedUser?.id || !verifiedUser?.email) {
        return A.json(res, 401, {
          error: 'Supabase could not verify this invitation session.'
        });
      }

      if (!verifiedUser.email_confirmed_at) {
        return A.json(res, 403, {
          error: 'Please verify your invitation email before continuing.'
        });
      }

      const rows = await A.adminRest(
        `ld_admin_invitations?id=eq.${encodeURIComponent(invitationId)}&select=*&limit=1`
      );

      const invitation = rows?.[0];

      if (
        !invitation ||
        !['sent', 'accepted'].includes(invitation.status)
      ) {
        return A.json(res, 404, {
          error: 'This invitation is not active. Contact LIFEDROP administration.'
        });
      }

      if (
        String(invitation.email).trim().toLowerCase() !==
        String(verifiedUser.email).trim().toLowerCase()
      ) {
        return A.json(res, 403, {
          error: 'The verified email address does not match this invitation.'
        });
      }

      if (
        invitation.auth_user_id &&
        invitation.auth_user_id !== verifiedUser.id
      ) {
        return A.json(res, 403, {
          error: 'This invitation belongs to a different account.'
        });
      }

      if (!['donor', 'hospital'].includes(invitation.role)) {
        return A.json(res, 403, {
          error: 'This invitation role is not permitted.'
        });
      }

      const currentMeta = verifiedUser.app_metadata || {};

      if (currentMeta.role === 'admin') {
        return A.json(res, 403, {
          error: 'A Super Admin account cannot accept a standard user invitation.'
        });
      }

      // STEP 1:
      // Provision the invited account in the database.
      // No trusted role is assigned if this operation fails.
      await A.adminRest(
        'rpc/ld_provision_invited_account',
        {
          method: 'POST',
          body: JSON.stringify({
            p_invitation_id: invitation.id,
            p_user_id: verifiedUser.id
          })
        }
      );

      // STEP 2:
      // Assign the trusted application role only after provisioning.
      const updated = await A.adminAuthFetch(
        `admin/users/${encodeURIComponent(verifiedUser.id)}`,
        {
          method: 'PUT',
          body: JSON.stringify({
            app_metadata: {
              ...currentMeta,
              role: invitation.role
            }
          })
        }
      );

      const trustedUser = updated.user || updated;

      // STEP 3:
      // Refresh the JWT so it contains the updated app_metadata role.
      const refreshedTokens = await A.authFetch(
        'token?grant_type=refresh_token',
        {
          method: 'POST',
          body: JSON.stringify({
            refresh_token: refreshToken
          })
        }
      );

      if (
        !refreshedTokens.access_token ||
        !refreshedTokens.refresh_token ||
        !refreshedTokens.user
      ) {
        return A.json(res, 500, {
          error: 'Your account has been provisioned. Please sign in again to complete the process.'
        });
      }

      // STEP 4:
      // Store the refreshed session using the existing secure session system.
      const sid = await A.saveSession(refreshedTokens);

      A.issueCookie(res, sid);

      return A.json(res, 200, {
        ok: true,
        user: refreshedTokens.user || trustedUser,
        role: invitation.role
      });
    }

    // ---------------------------------------------------------
    // LOGIN
    // ---------------------------------------------------------
    if (action === 'login') {
      await A.rateLimit(req, 'login', 10, 900);

      const email = String(input.email || '').trim().toLowerCase();
      const password = String(input.password || '');

      if (!email || !password) {
        return A.json(res, 400, {
          error: 'Enter your email and password.'
        });
      }

      const tokens = await A.authFetch(
        'token?grant_type=password',
        {
          method: 'POST',
          body: JSON.stringify({
            email,
            password
          })
        }
      );

      const sid = await A.saveSession(tokens);

      A.issueCookie(res, sid);

      return A.json(res, 200, {
        user: tokens.user
      });
    }

    // ---------------------------------------------------------
    // SIGNUP
    // ---------------------------------------------------------
    if (action === 'signup') {
      await A.rateLimit(req, 'signup', 5, 3600);

      const email = String(input.email || '').trim().toLowerCase();
      const password = String(input.password || '');

      const profile =
        input.profile && typeof input.profile === 'object'
          ? input.profile
          : {};

      if (!email || !password) {
        return A.json(res, 400, {
          error: 'Email and password are required.'
        });
      }

      const result = await A.authFetch(
        'signup',
        {
          method: 'POST',
          body: JSON.stringify({
            email,
            password,
            data: profile
          })
        }
      );

      if (result.access_token && result.user) {
        const sid = await A.saveSession(result);
        A.issueCookie(res, sid);
      }

      return A.json(res, 200, {
        user: result.user || null,
        verification_required: !result.access_token
      });
    }

    // ---------------------------------------------------------
    // VERIFY EMAIL / RECOVERY CODE
    // ---------------------------------------------------------
    if (action === 'verify') {
      await A.rateLimit(req, 'verify', 10, 900);

      const email = String(input.email || '').trim().toLowerCase();
      const token = String(input.token || '').trim();
      const type = String(input.type || '');

      if (
        !email ||
        !/^\d{6,8}$/.test(token) ||
        !['signup', 'recovery'].includes(type)
      ) {
        return A.json(res, 400, {
          error: 'Enter the valid email verification code.'
        });
      }

      const tokens = await A.authFetch(
        'verify',
        {
          method: 'POST',
          body: JSON.stringify({
            email,
            token,
            type
          })
        }
      );

      if (tokens.access_token && tokens.user) {
        const sid = await A.saveSession(tokens);
        A.issueCookie(res, sid);
      }

      return A.json(res, 200, {
        user: tokens.user || null,
        recovery: type === 'recovery'
      });
    }

    // ---------------------------------------------------------
    // PASSWORD RECOVERY REQUEST
    // ---------------------------------------------------------
    if (action === 'recovery') {
      await A.rateLimit(req, 'recovery', 5, 3600);

      const email = String(input.email || '').trim().toLowerCase();

      if (!email) {
        return A.json(res, 400, {
          error: 'Enter your email address.'
        });
      }

      await A.authFetch(
        'recover',
        {
          method: 'POST',
          body: JSON.stringify({
            email
          })
        }
      );

      return A.json(res, 200, {
        ok: true
      });
    }

    // ---------------------------------------------------------
    // UPDATE PASSWORD
    // ---------------------------------------------------------
    if (action === 'update-password') {
      const password = String(input.password || '');

      if (password.length < 12) {
        return A.json(res, 400, {
          error: 'Use at least 12 characters for your new password.'
        });
      }

      const session = await A.getSession(req, res);

      if (!session) {
        return A.json(res, 401, {
          error: 'Your recovery session has expired. Request a new code.'
        });
      }

      await A.authFetch(
        'user',
        {
          method: 'PUT',
          headers: {
            Authorization: `Bearer ${session.accessToken}`
          },
          body: JSON.stringify({
            password
          })
        }
      );

      await A.deleteSession(session.sidHash);
      A.clearSessionCookie(res);

      return A.json(res, 200, {
        ok: true
      });
    }

    // ---------------------------------------------------------
    // LOGOUT
    // ---------------------------------------------------------
    if (action === 'logout') {
      const session = await A.getSession(req, res);

      if (session) {
        try {
          await A.authFetch(
            'logout',
            {
              method: 'POST',
              headers: {
                Authorization: `Bearer ${session.accessToken}`
              },
              body: '{}'
            }
          );
        } catch {
          // Local session is still revoked below.
        }

        await A.deleteSession(session.sidHash);
      }

      A.clearSessionCookie(res);

      return A.json(res, 200, {
        ok: true
      });
    }

    // ---------------------------------------------------------
    // UNKNOWN ACTION
    // ---------------------------------------------------------
    return A.json(res, 404, {
      error: 'Unknown authentication action.'
    });

  } catch (e) {
    A.handleError(res, e);
  }
};
