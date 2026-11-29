import express from 'express';
import cookieParser from 'cookie-parser';
import jwt from 'jsonwebtoken';
import { createClient } from '@supabase/supabase-js';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scrypt as scryptCallback, timingSafeEqual, randomBytes, createHash } from 'node:crypto';
import { promisify } from 'node:util';
import bcrypt from 'bcryptjs';

const scrypt = promisify(scryptCallback);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = process.env.PORT || 10000;
const { SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, SESSION_SECRET, MAIN_ADMIN_USER_ID } = process.env;

if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY || !SESSION_SECRET || !MAIN_ADMIN_USER_ID) {
  console.error('Missing required environment variables: SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, SESSION_SECRET, MAIN_ADMIN_USER_ID.');
  process.exit(1);
}
if (SESSION_SECRET.length < 32) {
  console.error('SESSION_SECRET must contain at least 32 characters.');
  process.exit(1);
}

const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: { persistSession: false, autoRefreshToken: false }
});
app.disable('x-powered-by');
app.use(express.json({ limit: '2mb' }));
app.use(cookieParser());
app.use((req, res, next) => {
  res.set('X-Content-Type-Options', 'nosniff');
  res.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.set('Cache-Control', 'no-store');
  next();
});

async function readState() {
  const { data, error } = await supabase.from('app_state').select('data').eq('id', 1).single();
  if (error) throw error;
  if (!data?.data || !Array.isArray(data.data.users) || !Array.isArray(data.data.soldiers)) {
    throw new Error('Invalid app_state data structure.');
  }
  return data.data;
}
async function writeState(data) {
  const { error } = await supabase.from('app_state').upsert({ id: 1, data, updated_at: new Date().toISOString() }, { onConflict: 'id' });
  if (error) throw error;
}
function publicUser(user) {
  return {
    id: user.id,
    username: user.username,
    display: user.display || user.username,
    role: user.role || 'Staff',
    roleIds: Array.isArray(user.roleIds) ? user.roleIds : [],
    permissions: Array.isArray(user.permissions) ? user.permissions : [],
    soldierId: user.soldierId || null,
    isMainAdmin: user.id === MAIN_ADMIN_USER_ID,
    accountType: user.accountType || null
  };
}
async function verifyPassword(password, user) {
  if (typeof user.passwordHash === 'string') {
    const hash = user.passwordHash;
    if (/^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(hash)) return bcrypt.compare(password, hash);
    if (hash.startsWith('scrypt$')) {
      const parts = hash.split('$');
      if (parts.length !== 3 || !/^[0-9a-fA-F]{128}$/.test(parts[2])) return false;
      const actual = Buffer.from(await scrypt(password, parts[1], 64));
      const expected = Buffer.from(parts[2], 'hex');
      return actual.length === expected.length && expected.length === 64 && timingSafeEqual(actual, expected);
    }
  }
  return typeof user.password === 'string' && user.password === password;
}
async function hashPassword(password) {
  return bcrypt.hash(password, 12);
}
async function auth(req, res, next) {
  try {
    const token = req.cookies.bb_session || req.cookies.mo_session;
    if (!token) return res.status(401).json({ error: 'Please sign in.' });
    const payload = jwt.verify(token, SESSION_SECRET);
    const state = await readState();
    const user = state.users.find(u => u.id === payload.userId);
    if (!user) return res.status(401).json({ error: 'Account no longer exists. Please sign in again.' });
    req.state = state;
    req.user = publicUser(user);
    req.rawUser = user;
    req.isMainAdmin = user.id === MAIN_ADMIN_USER_ID;
    next();
  } catch (err) {
    if (err?.name !== 'JsonWebTokenError' && err?.name !== 'TokenExpiredError') console.error('[AUTH_ERROR]', err);
    res.status(401).json({ error: 'Session expired. Please sign in again.' });
  }
}
function hasGlobalPermission(req, permission) {
  if (permission === 'users.manage') return req.isMainAdmin;
  if (req.isMainAdmin || req.user.permissions.includes('*') || req.user.permissions.includes(permission)) return true;
  const roles = (req.state.roles || []).filter(r => (req.user.roleIds || []).includes(r.id) && (r.ministries || []).includes('defence'));
  return roles.some(r => (r.permissions || []).includes('*') || (r.permissions || []).includes(permission));
}
function hasMinistryAccess(state,userId,ministry){
 const member=(state.ministryMembers||[]).some(x=>x.userId===userId&&x.ministry===ministry);
 const user=(state.users||[]).find(u=>u.id===userId);
 const role=(state.roles||[]).some(r=>(user?.roleIds||[]).includes(r.id)&&(r.ministries||[]).includes(ministry));
 return member||role;
}
function ministryPermission(state, userId, ministry, permission, isAdmin) {
  if (isAdmin) return true;
  if (permission === 'users.manage') return false;
  const membership = (state.ministryMembers || []).find(x => x.userId === userId && x.ministry === ministry);
  const direct = !!membership && (membership.permissions || []).some(p => p === '*' || p === permission);
  const user = (state.users || []).find(u => u.id === userId);
  const roles = (state.roles || []).filter(r => (user?.roleIds || []).includes(r.id) && (r.ministries || []).includes(ministry));
  return direct || roles.some(r => (r.permissions || []).includes('*') || (r.permissions || []).includes(permission));
}
function jsonEqual(a, b) { return JSON.stringify(a ?? null) === JSON.stringify(b ?? null); }
function changedKeys(oldState, newState) {
  const keys = new Set([...Object.keys(oldState || {}), ...Object.keys(newState || {})]);
  return [...keys].filter(k => {
    if (k === 'roles') return !jsonEqual(oldState?.roles || [], newState?.roles || []);
    return !jsonEqual(oldState?.[k], newState?.[k]);
  });
}
function validateNonAdminChanges(req, nextState) {
  const old = req.state;
  const changed = changedKeys(old, nextState);
  for (const key of changed) {
    if (key === 'audit') continue;
    if (key === 'soldiers' && hasGlobalPermission(req, 'soldiers.manage')) continue;
    if (key === 'trainings' && hasGlobalPermission(req, 'trainings.manage')) continue;
    if (key === 'deployments' && hasGlobalPermission(req, 'deployments.manage')) continue;
    if (key === 'brigades' && hasGlobalPermission(req, 'brigades.manage')) continue;
    if ((key === 'ranks' || key === 'promotionPoints') && hasGlobalPermission(req, 'ranks.manage')) continue;
    if (key === 'users') {
      const stripCredentials = u => { const { password, passwordHash, ...safe } = u; return safe; };
      const oldUsers = new Map(old.users.map(u => [u.id, stripCredentials(u)]));
      const newUsers = new Map(nextState.users.map(u => [u.id, stripCredentials(u)]));
      const removedOrChanged = [...oldUsers].some(([id, user]) => !newUsers.has(id) || !jsonEqual(user, newUsers.get(id)));
      const added = [...newUsers].filter(([id]) => !oldUsers.has(id)).map(([id]) => nextState.users.find(u => u.id === id));
      if (!removedOrChanged && added.length && hasGlobalPermission(req, 'soldiers.manage') && added.every(u => u.role === 'Soldier' && u.soldierId && u.id && u.username && (!u.permissions || u.permissions.length === 0) && nextState.soldiers.some(s => s.id === u.soldierId))) continue;
      return 'Only the main administrator can edit existing accounts. Staff may create Soldier accounts when authorised.';
    }
    if (key === 'announcements') {
      const oldRows = new Map((old.announcements || []).map(a => [a.id, a]));
      const newRows = new Map((nextState.announcements || []).map(a => [a.id, a]));
      if ([...oldRows].some(([id, a]) => !newRows.has(id) || !jsonEqual(a, newRows.get(id)))) return 'Only the main administrator can delete or edit announcements.';
      const additions = [...newRows].filter(([id]) => !oldRows.has(id)).map(([, a]) => a);
      const allowed = additions.every(a => {
        if (a.visibility === 'internal') return a.ministry === 'government' && ministryPermission(old, req.user.id, 'government', 'government.internal', false);
        if (a.ministry === 'defence' && hasMinistryAccess(old, req.user.id, 'defence')) return true;
        return ministryPermission(old, req.user.id, a.ministry, a.ministry === 'propaganda' ? 'propaganda.manage' : 'announcements.manage', false);
      });
      if (allowed) continue;
      return 'You do not have permission to publish in this ministry.';
    }
    if (key === 'salaryRecords') {
      const governmentRole = (old.ministryMembers || []).find(x => x.userId === req.user.id && x.ministry === 'government');
      const isPrimeMinister = governmentRole && String(governmentRole.position || '').toLowerCase() === 'prime minister';
      if (!ministryPermission(old, req.user.id, 'finance', 'finance.manage', false) && !isPrimeMinister) return 'You do not have Finance payroll permission.';
      const oldRows = new Map((old.salaryRecords || []).map(x => [x.id, x]));
      const newRows = new Map((nextState.salaryRecords || []).map(x => [x.id, x]));
      if ([...oldRows].some(([id, x]) => !newRows.has(id) || !jsonEqual(x, newRows.get(id)))) return 'Salary records cannot be edited or deleted by this account.';
      continue;
    }
    return `You are not authorised to change ${key}.`;
  }
  return null;
}

app.get('/api/health', (_req, res) => res.json({ ok: true, service: 'balkan-borders-rp' }));
app.get('/api/public', async (_req, res) => {
  try {
    const state = await readState();
    const announcements = (state.announcements || [])
      .filter(a => a.visibility !== 'internal')
      .map(a => ({ id: a.id, ministry: a.ministry, title: a.title, body: a.body, description: a.description, url: a.url, kind: a.kind, createdAt: a.createdAt }));
    res.json({ announcements });
  } catch (err) {
    console.error('[PUBLIC_FEED_ERROR]', err);
    res.status(500).json({ error: 'Public announcements are temporarily unavailable.' });
  }
});
app.post('/api/login', async (req, res) => {
  try {
    const username = String(req.body?.username || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    if (!username || !password) return res.status(400).json({ error: 'Enter username and password.' });
    const state = await readState();
    const user = state.users.find(u => String(u.username || '').trim().toLowerCase() === username);
    if (!user || !(await verifyPassword(password, user))) return res.status(401).json({ error: 'Incorrect username or password.' });
    // Upgrade legacy plaintext credentials on successful login. Existing users keep the same password.
    if (typeof user.password === 'string' && !user.passwordHash) {
      user.passwordHash = await hashPassword(password);
      delete user.password;
      await writeState(state);
    }
    const safe = publicUser(user);
    const token = jwt.sign({ userId: user.id }, SESSION_SECRET, { expiresIn: '12h', issuer: 'balkan-borders-rp' });
    res.cookie('bb_session', token, { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', maxAge: 43200000, path: '/' });
    // Legacy cookie is cleared so old sessions cannot keep using the previous auth path.
    res.clearCookie('mo_session', { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', path: '/' });
    res.json({ user: safe });
  } catch (err) {
    console.error('[LOGIN_ERROR]', err);
    res.status(500).json({ error: 'Unable to sign in right now.' });
  }
});

function issueSession(res,user){
 const token=jwt.sign({userId:user.id},SESSION_SECRET,{expiresIn:'12h',issuer:'balkan-borders-rp'});
 res.cookie('bb_session',token,{httpOnly:true,secure:process.env.NODE_ENV==='production',sameSite:'lax',maxAge:43200000,path:'/'});
 res.clearCookie('mo_session',{httpOnly:true,secure:process.env.NODE_ENV==='production',sameSite:'lax',path:'/'});
}
app.post('/api/citizen/register',async(req,res)=>{
 try{
  const username=String(req.body?.username||'').trim(),password=String(req.body?.password||'');
  if(!/^[a-zA-Z0-9_.-]{3,24}$/.test(username))return res.status(400).json({error:'Username must be 3–24 characters (letters, numbers, . _ -).'});
  if(password.length<8)return res.status(400).json({error:'Password must contain at least 8 characters.'});
  const state=await readState();if(state.users.some(u=>String(u.username||'').toLowerCase()===username.toLowerCase()))return res.status(409).json({error:'Username is already taken.'});
  const user={id:randomBytes(16).toString('hex'),username,display:username,role:'Citizen',permissions:[],roleIds:[],accountType:'citizen',createdAt:new Date().toISOString(),passwordHash:await hashPassword(password)};
  state.users.push(user);await writeState(state);issueSession(res,user);return res.status(201).json({user:publicUser(user)});
 }catch(err){console.error('[CITIZEN_REGISTER]',err);res.status(500).json({error:'Unable to create citizen account.'});}
});
app.get('/api/citizen/questions',async(_req,res)=>{
 try{const state=await readState();const questions=Array.isArray(state.citizenApplicationQuestions)?state.citizenApplicationQuestions:defaultCitizenQuestions();res.json({questions:questions.filter(q=>q&&q.active!==false).map(q=>({id:q.id,label:q.label,required:q.required!==false,type:q.type==='textarea'?'textarea':'text'}))});}
 catch(err){console.error('[CITIZEN_QUESTIONS]',err);res.status(500).json({error:'Unable to load application questions.'});}
});
function defaultCitizenQuestions(){return [
 {id:'why',label:'Why do you want to join the Royal Serbian Armed Forces?',required:true,type:'textarea',active:true},
 {id:'experience',label:'Do you have previous military or roleplay experience?',required:true,type:'textarea',active:true},
 {id:'availability',label:'When are you usually available?',required:true,type:'text',active:true}
];}
app.post('/api/citizen/applications',auth,async(req,res)=>{
 try{
  if(req.user.role!=='Citizen'&&req.rawUser.accountType!=='citizen')return res.status(403).json({error:'Citizen account required.'});
  const state=req.state,questions=(Array.isArray(state.citizenApplicationQuestions)?state.citizenApplicationQuestions:defaultCitizenQuestions()).filter(q=>q&&q.active!==false);
  const answers=req.body?.answers||{};
  for(const q of questions)if(q.required!==false&&!String(answers[q.id]||'').trim())return res.status(400).json({error:'Please answer: '+q.label});
  state.citizenApplications=Array.isArray(state.citizenApplications)?state.citizenApplications:[];
  if(state.citizenApplications.some(a=>a.userId===req.user.id&&a.status==='pending'))return res.status(409).json({error:'You already have a pending army application.'});
  const application={id:randomBytes(16).toString('hex'),userId:req.user.id,username:req.user.username,answers:Object.fromEntries(questions.map(q=>[q.id,String(answers[q.id]||'').trim().slice(0,5000)])),status:'pending',submittedAt:new Date().toISOString()};
  state.citizenApplications.unshift(application);await writeState(state);res.status(201).json({ok:true,application:{id:application.id,status:application.status}});
 }catch(err){console.error('[CITIZEN_APPLICATION]',err);res.status(500).json({error:'Unable to submit application.'});}
});
function oauthConfig(provider){
 if(provider==='discord')return {clientId:process.env.DISCORD_CLIENT_ID,secret:process.env.DISCORD_CLIENT_SECRET,redirect:process.env.DISCORD_REDIRECT_URI,authorize:'https://discord.com/oauth2/authorize',token:'https://discord.com/api/oauth2/token'};
 return null;
}
app.get('/api/roblox/user/:id',async(req,res)=>{
 try{
  const id=String(req.params.id||'').trim();
  if(!/^\\d{5,20}$/.test(id))return res.status(400).json({error:'Enter a valid numeric Roblox User ID.'});
  const response=await fetch('https://users.roblox.com/v1/users/'+encodeURIComponent(id));const profile=await response.json();
  if(!response.ok||!profile.name)return res.status(404).json({error:'Roblox account was not found.'});
  res.set('Cache-Control','public, max-age=300');return res.json({id:String(profile.id),username:profile.name,displayName:profile.displayName||profile.name});
 }catch(err){console.error('[ROBLOX_LOOKUP]',err);res.status(502).json({error:'Roblox account lookup is temporarily unavailable.'});}
});
app.get('/auth/:provider',async(req,res)=>{
 const provider=req.params.provider,config=oauthConfig(provider);
 if(provider!=='discord')return res.status(404).send('Only Discord sign-in is enabled.');
 if(!config||!config.clientId||!config.secret||!config.redirect)return res.status(503).send('Discord OAuth is not configured in Render environment variables.');
 const verifier=randomBytes(32).toString('base64url'),state=randomBytes(24).toString('base64url');
 const challenge=createHash('sha256').update(verifier).digest('base64url');
 res.cookie('bb_oauth_tx',jwt.sign({provider,state,verifier},SESSION_SECRET,{expiresIn:'10m'}),{httpOnly:true,secure:process.env.NODE_ENV==='production',sameSite:'lax',maxAge:600000,path:'/'});
 const url=new URL(config.authorize);url.searchParams.set('client_id',config.clientId);url.searchParams.set('redirect_uri',config.redirect);url.searchParams.set('response_type','code');url.searchParams.set('scope','identify');url.searchParams.set('state',state);url.searchParams.set('code_challenge',challenge);url.searchParams.set('code_challenge_method','S256');
 res.redirect(url.toString());
});
app.get('/auth/:provider/callback',async(req,res)=>{
 const provider=req.params.provider,config=oauthConfig(provider),txToken=req.cookies.bb_oauth_tx;
 if(provider!=='discord')return res.status(404).send('Only Discord sign-in is enabled.');
 const opts={httpOnly:true,secure:process.env.NODE_ENV==='production',sameSite:'lax',path:'/'};res.clearCookie('bb_oauth_tx',opts);
 try{
  if(!config||!txToken)return res.redirect('/?authError=oauth_setup');
  const tx=jwt.verify(txToken,SESSION_SECRET);if(tx.provider!==provider||!req.query.state||req.query.state!==tx.state||!req.query.code)return res.redirect('/?authError=oauth_state');
  const body=new URLSearchParams({client_id:config.clientId,client_secret:config.secret,grant_type:'authorization_code',code:String(req.query.code),redirect_uri:config.redirect,code_verifier:tx.verifier});
  const tokenResponse=await fetch(config.token,{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body});
  const tokenData=await tokenResponse.json();if(!tokenResponse.ok||!tokenData.access_token)throw new Error('OAuth token exchange failed');
  let identity;
  if(provider==='discord'){
   const profileResponse=await fetch('https://discord.com/api/users/@me',{headers:{Authorization:'Bearer '+tokenData.access_token}});
   identity=await profileResponse.json();if(!profileResponse.ok||!identity.id)throw new Error('Discord identity could not be verified');
   identity.providerId=String(identity.id);identity.username=identity.global_name||identity.username;
  }
  const data=await readState(),soldier=(data.soldiers||[]).find(s=>String(s.discordId||'')===identity.providerId);
  let user=soldier?(data.users||[]).find(u=>u.id===soldier.userId||u.soldierId===soldier.id):null;
  if(!user)user=(data.users||[]).find(u=>String(u.authLinks?.[provider]||'')===identity.providerId);
  if(!user)return res.redirect('/?authError=not_linked');
  if(user.role==='Soldier'||user.soldierId){
   const linkedSoldier=(data.soldiers||[]).find(s=>s.id===(user.soldierId||soldier?.id));
   if(!linkedSoldier||!linkedSoldier.robloxId)return res.redirect('/?authError=soldier_links_incomplete');
   if(String(linkedSoldier.discordId||'')!==identity.providerId)return res.redirect('/?authError=not_linked');
  }
  issueSession(res,user);res.redirect('/');
 }catch(err){console.error('[OAUTH_CALLBACK]',provider,err.message);res.redirect('/?authError=oauth_failed');}
});
app.post('/api/logout', (_req, res) => {
  const opts = { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', path: '/' };
  res.clearCookie('bb_session', opts); res.clearCookie('mo_session', opts); res.json({ ok: true });
});
app.get('/api/state', auth, (req, res) => {
  const copy = structuredClone(req.state);
  if (!req.isMainAdmin) copy.citizenApplications = (copy.citizenApplications || []).filter(a => a.userId === req.user.id);
  copy.users = copy.users.map(u => {
    if (req.isMainAdmin) return u;
    const { password, passwordHash, ...safe } = u;
    return safe;
  });
  res.json(copy);
});
app.put('/api/state', auth, async (req, res) => {
  try {
    const nextState = req.body;
    if (!nextState || !Array.isArray(nextState.users) || !Array.isArray(nextState.soldiers)) return res.status(400).json({ error: 'Invalid data format.' });
    if (JSON.stringify(nextState).length > 2_000_000) return res.status(413).json({ error: 'State payload is too large.' });
    const previousMain = req.state.users.find(u => u.id === MAIN_ADMIN_USER_ID);
    const incomingMain = nextState.users.find(u => u.id === MAIN_ADMIN_USER_ID);
    if (previousMain && (!incomingMain || JSON.stringify(previousMain) !== JSON.stringify(incomingMain))) {
      return res.status(403).json({ error: 'The main administrator account is protected and cannot be modified.' });
    }
    if ((nextState.roles || []).some(role => (role.permissions || []).includes('users.manage'))) {
      return res.status(400).json({ error: 'Account management cannot be granted through roles.' });
    }
    const validMinistries = new Set(['defence','foreign','economy','finance','propaganda','government']);
    const validPermissions = new Set(['*','announcements.manage','finance.manage','propaganda.manage','government.internal','soldiers.view','soldiers.manage','trainings.manage','deployments.manage','brigades.manage','ranks.manage','audit.view']);
    if ((nextState.roles || []).some(role => !role.id || !String(role.name || '').trim() || !Array.isArray(role.ministries) || !role.ministries.length || role.ministries.some(m => !validMinistries.has(m)) || !Array.isArray(role.permissions) || !role.permissions.length || role.permissions.some(p => !validPermissions.has(p)))) {
      return res.status(400).json({ error: 'Role definition is invalid.' });
    }
    if (!req.isMainAdmin) {
      const denied = validateNonAdminChanges(req, nextState);
      if (denied) return res.status(403).json({ error: denied });
      // Preserve server-side credential fields; a client must never erase or set another account's hashes.
      const incoming = new Map(nextState.users.map(u => [u.id, u]));
      const addedUsers = nextState.users.filter(u => !req.state.users.some(oldUser => oldUser.id === u.id));
      nextState.users = req.state.users.map(oldUser => {
        const updated = incoming.get(oldUser.id) || oldUser;
        return { ...updated, password: oldUser.password, passwordHash: oldUser.passwordHash };
      });
      for (const added of addedUsers) {
        if (typeof added.password === 'string' && added.password.length) {
          added.passwordHash = await hashPassword(added.password);
          delete added.password;
        }
      }
      nextState.users.push(...addedUsers);
      nextState.ministryMembers = req.state.ministryMembers || [];
    }
    if (req.isMainAdmin) {
      // Hash any newly supplied or changed password before persisting account data.
      const oldUsers = new Map(req.state.users.map(u => [u.id, u]));
      for (const user of nextState.users) {
        const oldUser = oldUsers.get(user.id);
        if (typeof user.password === 'string' && user.password.length) {
          if (!oldUser || user.password !== oldUser.password || user.passwordHash !== oldUser.passwordHash) {
            user.passwordHash = await hashPassword(user.password);
          }
          delete user.password;
        }
      }
    }
    await writeState(nextState);
    res.json({ ok: true });
  } catch (err) {
    console.error('[STATE_SAVE_ERROR]', err);
    res.status(500).json({ error: 'Saving changes failed.' });
  }
});
app.get('/api/me', auth, (req, res) => res.json({ user: req.user }));

app.use(express.static(__dirname, { extensions: ['html'] }));
app.use((_req, res) => res.sendFile(path.join(__dirname, 'NOVIindex.html')));
app.listen(PORT, () => console.log(`Balkan Borders RP server listening on ${PORT}`));