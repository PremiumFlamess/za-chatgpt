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

function ensureParliamentData(state){
 state.parliament=state.parliament&&typeof state.parliament==='object'?state.parliament:{};
 const p=state.parliament;p.settings={partyApplicationsOpen:false,electionsOpen:false,electionsClosed:false,...(p.settings||{})};p.parties=Array.isArray(p.parties)?p.parties:[];p.partyRequests=Array.isArray(p.partyRequests)?p.partyRequests:[];p.ballots=Array.isArray(p.ballots)?p.ballots:[];p.seats=Array.isArray(p.seats)?p.seats:Array.from({length:25},(_,i)=>({id:'seat-'+(i+1),number:i+1,partyId:null,citizenRegistryId:null}));p.seats=Array.from({length:25},(_,i)=>p.seats.find(x=>x.number===i+1)||{id:'seat-'+(i+1),number:i+1,partyId:null,citizenRegistryId:null});p.officers={speaker:null,deputyLeft:null,deputyRight:null,...(p.officers||{})};state.roles=Array.isArray(state.roles)?state.roles:[];
 const roles=[{id:'parl-speaker',name:'President of Parliament',ministries:['parliament'],permissions:['parliament.manage','parliament.assign','parliament.view']},{id:'parl-deputy-speaker',name:'Deputy President of Parliament',ministries:['parliament'],permissions:['parliament.manage','parliament.assign','parliament.view']},{id:'parl-mp',name:'Member of Parliament',ministries:['parliament'],permissions:['parliament.view']},{id:'parl-party-leader',name:'Political Party Leader',ministries:['parliament'],permissions:['parliament.party.manage','parliament.view']}];
 for(const role of roles)if(!state.roles.some(x=>x.id===role.id))state.roles.push(role);return p;
}
function citizenRecordForUser(state,id){return (state.citizenRegistry||[]).find(x=>x.userId===id)||null;}
function parliamentPositionForUser(state,id){return citizenRecordForUser(state,id)?.parliamentPosition||null;}
function citizenProfileForParliament(state,r){const u=(state.users||[]).find(x=>x.id===r.userId),rb=r.roblox||{},dc=r.discord||{};return {id:r.id,username:u?.username||'',roblox:{id:rb.id||'',username:rb.username||'',avatarUrl:rb.avatarUrl||'',profileUrl:'https://www.roblox.com/users/'+(rb.id||'')+'/profile'},discord:{id:dc.id||'',username:dc.username||dc.displayName||'',avatarUrl:dc.avatarUrl||'',profileUrl:'https://discord.com/users/'+(dc.id||'')},position:r.parliamentPosition||null};}
async function refreshCitizenAvatarFields(records){
 const list=(Array.isArray(records)?records:[records]).filter(Boolean);
 await Promise.all(list.map(async record=>{
  record.roblox=record.roblox||{};record.discord=record.discord||{};
  const rid=String(record.roblox.id||''),did=String(record.discord.id||'');
  const jobs=[];
  if(/^\d{5,20}$/.test(rid))jobs.push((async()=>{try{
   const t=await fetch('https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds='+encodeURIComponent(rid)+'&size=150x150&format=Png&isCircular=true');
   if(t.ok){const j=await t.json();const url=j?.data?.[0]?.imageUrl;if(url)record.roblox.avatarUrl=url;}if(!record.roblox.avatarUrl)record.roblox.avatarUrl='https://www.roblox.com/headshot-thumbnail/image?userId='+encodeURIComponent(rid)+'&width=150&height=150&format=png';
  }catch(e){console.warn('[ROBLOX_AVATAR_REFRESH]',e.message);}})());
  if(/^\d{17,20}$/.test(did)&&process.env.DISCORD_BOT_TOKEN)jobs.push((async()=>{try{
   const d=await fetch('https://discord.com/api/v10/users/'+encodeURIComponent(did),{headers:{Authorization:'Bot '+process.env.DISCORD_BOT_TOKEN}});
   if(d.ok){const j=await d.json();record.discord.username=j.global_name||j.username||record.discord.username;record.discord.displayName=j.global_name||j.username||record.discord.displayName;record.discord.avatarUrl=j.avatar?'https://cdn.discordapp.com/avatars/'+j.id+'/'+j.avatar+(String(j.avatar).startsWith('a_')?'.gif':'.png')+'?size=128':'https://cdn.discordapp.com/embed/avatars/'+(Number(BigInt(j.id)>>22n)%6)+'.png';}
  }catch(e){console.warn('[DISCORD_AVATAR_REFRESH]',e.message);}})());
  await Promise.all(jobs);
 }));
 return records;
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
    ensureParliamentData(state);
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
  if (permission === 'users.manage') return req.isMainAdmin || req.rawUser?.role === 'Royal Family';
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
    if (key === 'trainings' && (hasGlobalPermission(req, 'trainings.manage') || req.rawUser?.role === 'Trainer')) continue;
    if (key === 'tryouts' && (hasGlobalPermission(req, 'trainings.manage') || req.rawUser?.role === 'Trainer')) continue;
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
app.post('/api/visit',async(req,res)=>{try{const state=await readState(),day=new Date().toISOString().slice(0,10);state.siteStats=state.siteStats||{totalVisits:0,daily:{}};state.siteStats.totalVisits=Number(state.siteStats.totalVisits||0)+1;state.siteStats.daily=state.siteStats.daily||{};state.siteStats.daily[day]=Number(state.siteStats.daily[day]||0)+1;await writeState(state);res.json({ok:true});}catch(err){console.error('[VISIT_TRACKING]',err);res.status(500).json({error:'Visit tracking unavailable.'});}});
app.post('/api/audit-event',auth,async(req,res)=>{try{const state=req.state;state.audit=Array.isArray(state.audit)?state.audit:[];state.audit.unshift({id:randomBytes(8).toString('hex'),user:req.user.username,action:String(req.body?.action||'UI_ACTION').slice(0,60),details:String(req.body?.details||'').slice(0,200),time:new Date().toISOString(),source:'ui'});if(state.audit.length>10000)state.audit.length=10000;await writeState(state);res.json({ok:true});}catch(err){console.error('[AUDIT_EVENT]',err);res.status(500).json({error:'Unable to record audit event.'});}});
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

app.get('/api/parliament/public',async(_req,res)=>{try{const st=await readState(),p=ensureParliamentData(st),find=id=>(st.citizenRegistry||[]).find(x=>x.id===id),assigned=[...p.seats.map(x=>find(x.citizenRegistryId)),...['speaker','deputyLeft','deputyRight'].map(k=>find(p.officers[k]))].filter(Boolean),before=JSON.stringify(assigned.map(x=>({id:x.id,roblox:x.roblox,discord:x.discord})));await refreshCitizenAvatarFields(assigned);const after=JSON.stringify(assigned.map(x=>({id:x.id,roblox:x.roblox,discord:x.discord})));if(before!==after)await writeState(st);const seats=p.seats.map(x=>({...x,member:find(x.citizenRegistryId)?citizenProfileForParliament(st,find(x.citizenRegistryId)):null})),officers={};for(const k of ['speaker','deputyLeft','deputyRight']){const x=find(p.officers[k]);officers[k]=x?citizenProfileForParliament(st,x):null;}res.json({parties:p.parties.filter(x=>x.status==='approved').map(x=>({id:x.id,name:x.name,color:x.color})),seats,officers,electionsClosed:!!p.settings.electionsClosed,results:p.settings.electionsClosed?electionResults(p):[]});}catch(e){console.error('[PARLIAMENT_PUBLIC]',e);res.status(500).json({error:'Parliament data unavailable.'});}});
app.post('/api/parliament/party',auth,async(req,res)=>{try{const st=req.state,p=ensureParliamentData(st);if(!(req.rawUser.accountType==='citizen'||req.rawUser.role==='Citizen'))return res.status(403).json({error:'Citizen account required.'});if(!p.settings.partyApplicationsOpen)return res.status(403).json({error:'Party applications are closed.'});const rec=citizenRecordForUser(st,req.user.id);if(!rec)return res.status(403).json({error:'Verified citizen identity required.'});const name=String(req.body?.name||'').trim().slice(0,80),color=String(req.body?.color||'');if(name.length<3||!/^#[0-9a-fA-F]{6}$/.test(color))return res.status(400).json({error:'Enter a party name and valid colour.'});if(p.parties.some(x=>x.leaderRegistryId===rec.id)||p.partyRequests.some(x=>x.leaderRegistryId===rec.id&&x.status==='pending'))return res.status(409).json({error:'You already have a party request.'});const party={id:randomBytes(12).toString('hex'),name,color,leaderRegistryId:rec.id,leaderUserId:req.user.id,members:[rec.id],status:'pending',createdAt:new Date().toISOString()};p.parties.push(party);p.partyRequests.push({id:randomBytes(12).toString('hex'),partyId:party.id,type:'create',status:'pending',createdAt:new Date().toISOString()});await writeState(st);res.status(201).json({ok:true});}catch(e){console.error('[PARLIAMENT_PARTY]',e);res.status(500).json({error:'Unable to submit party request.'});}});
app.post('/api/admin/parliament/party/:id/decision',auth,async(req,res)=>{try{if(!req.isMainAdmin)return res.status(403).json({error:'Main administrator only.'});const st=req.state,p=ensureParliamentData(st),party=p.parties.find(x=>x.id===req.params.id);if(!party)return res.status(404).json({error:'Party not found.'});const decision=String(req.body?.decision||'');if(!['approved','rejected'].includes(decision))return res.status(400).json({error:'Invalid decision.'});party.status=decision;party.reviewedAt=new Date().toISOString();party.reviewedBy=req.user.username;const leader=st.users.find(x=>x.id===party.leaderUserId);if(leader){leader.roleIds=Array.isArray(leader.roleIds)?leader.roleIds.filter(x=>x!=='parl-party-leader'):[];if(decision==='approved')leader.roleIds.push('parl-party-leader');}await writeState(st);res.json({ok:true});}catch(e){console.error('[PARLIAMENT_REVIEW]',e);res.status(500).json({error:'Unable to review party.'});}});
app.put('/api/admin/parliament',auth,async(req,res)=>{try{if(!req.isMainAdmin)return res.status(403).json({error:'Main administrator only.'});const st=req.state,p=ensureParliamentData(st),inc=req.body?.parliament;if(!inc||!Array.isArray(inc.seats)||inc.seats.length!==25)return res.status(400).json({error:'Exactly 25 seats are required.'});const ids=new Set((st.citizenRegistry||[]).map(x=>x.id)),partyIds=new Set(p.parties.filter(x=>x.status==='approved').map(x=>x.id));p.seats=inc.seats.map((x,i)=>{const citizenRegistryId=x.citizenRegistryId||null,partyId=x.partyId||null;if(citizenRegistryId&&!ids.has(citizenRegistryId))throw Error('Unverified citizen selected.');if(partyId&&!partyIds.has(partyId))throw Error('Party is not approved.');return {id:'seat-'+(i+1),number:i+1,citizenRegistryId,partyId};});p.officers={speaker:inc.officers?.speaker||null,deputyLeft:inc.officers?.deputyLeft||null,deputyRight:inc.officers?.deputyRight||null};for(const id of Object.values(p.officers))if(id&&!ids.has(id))throw Error('Officers must be verified citizens.');p.settings={...p.settings,...(inc.settings||{})};const pos=new Map();for(const x of p.seats)if(x.citizenRegistryId)pos.set(x.citizenRegistryId,'Member of Parliament');if(p.officers.speaker)pos.set(p.officers.speaker,'President of Parliament');if(p.officers.deputyLeft)pos.set(p.officers.deputyLeft,'Deputy President of Parliament');if(p.officers.deputyRight)pos.set(p.officers.deputyRight,'Deputy President of Parliament');for(const rec of st.citizenRegistry||[]){rec.parliamentPosition=pos.get(rec.id)||null;const u=st.users.find(x=>x.id===rec.userId);if(u){u.roleIds=Array.isArray(u.roleIds)?u.roleIds.filter(x=>!['parl-speaker','parl-deputy-speaker','parl-mp'].includes(x)):[];if(rec.parliamentPosition==='President of Parliament')u.roleIds.push('parl-speaker');else if(rec.parliamentPosition==='Deputy President of Parliament')u.roleIds.push('parl-deputy-speaker');else if(rec.parliamentPosition==='Member of Parliament')u.roleIds.push('parl-mp');}}await writeState(st);res.json({ok:true});}catch(e){console.error('[PARLIAMENT_SAVE]',e);res.status(400).json({error:e.message||'Unable to save Parliament.'});}});


app.get('/api/parliament/my-party',auth,(req,res)=>{const p=ensureParliamentData(req.state),party=p.parties.find(x=>x.leaderUserId===req.user.id&&x.status==='approved');if(!party)return res.status(404).json({error:'No approved party is linked to this account.'});const directory=(req.state.citizenRegistry||[]).map(x=>citizenProfileForParliament(req.state,x));res.json({party,directory});});
app.put('/api/parliament/my-party',auth,async(req,res)=>{try{const p=ensureParliamentData(req.state),party=p.parties.find(x=>x.leaderUserId===req.user.id&&x.status==='approved');if(!party)return res.status(403).json({error:'Only the approved party leader can edit this party.'});const ids=new Set((req.state.citizenRegistry||[]).map(x=>x.id)),members=Array.isArray(req.body?.members)?[...new Set(req.body.members.map(String))]:party.members||[];if(members.some(id=>!ids.has(id)))return res.status(400).json({error:'All party members must be verified citizens.'});if(!members.includes(party.leaderRegistryId))members.push(party.leaderRegistryId);party.members=members;const requestedName=String(req.body?.name||'').trim().slice(0,80);let requestCreated=false;if(requestedName&&requestedName!==party.name){if(requestedName.length<3)return res.status(400).json({error:'Party name must contain at least 3 characters.'});const pending=p.partyRequests.some(x=>x.partyId===party.id&&x.type==='rename'&&x.status==='pending');if(pending)return res.status(409).json({error:'A party name request is already awaiting review.'});p.partyRequests.unshift({id:randomBytes(12).toString('hex'),partyId:party.id,type:'rename',requestedName,requestedBy:req.user.id,status:'pending',createdAt:new Date().toISOString()});requestCreated=true;}await writeState(req.state);res.json({ok:true,requestCreated});}catch(e){console.error('[PARLIAMENT_PARTY_EDIT]',e);res.status(500).json({error:'Unable to update party.'});}});
app.post('/api/admin/parliament/requests/:id/decision',auth,async(req,res)=>{try{if(!req.isMainAdmin)return res.status(403).json({error:'Main administrator only.'});const p=ensureParliamentData(req.state),request=p.partyRequests.find(x=>x.id===req.params.id);if(!request||request.status!=='pending')return res.status(404).json({error:'Pending request not found.'});const decision=String(req.body?.decision||'');if(!['approved','rejected'].includes(decision))return res.status(400).json({error:'Invalid decision.'});request.status=decision;request.reviewedAt=new Date().toISOString();request.reviewedBy=req.user.username;if(decision==='approved'&&request.type==='rename'){const party=p.parties.find(x=>x.id===request.partyId);if(party)party.name=request.requestedName;}await writeState(req.state);res.json({ok:true});}catch(e){console.error('[PARLIAMENT_REQUEST_REVIEW]',e);res.status(500).json({error:'Unable to review request.'});}});
app.get('/api/parliament/eligible-citizens',auth,(req,res)=>{const st=req.state,pos=parliamentPositionForUser(st,req.user.id);if(!req.isMainAdmin&&!['President of Parliament','Deputy President of Parliament'].includes(pos))return res.status(403).json({error:'Only the Main Admin, President or Deputy President may manage MP status.'});res.json({citizens:(st.citizenRegistry||[]).map(x=>citizenProfileForParliament(st,x))});});
app.post('/api/admin/parliament/reset',auth,async(req,res)=>{try{if(!req.isMainAdmin)return res.status(403).json({error:'Main administrator only.'});const st=req.state,p=ensureParliamentData(st);for(const rec of st.citizenRegistry||[])delete rec.parliamentPosition;for(const u of st.users||[])u.roleIds=Array.isArray(u.roleIds)?u.roleIds.filter(id=>!['parl-speaker','parl-deputy-speaker','parl-mp','parl-party-leader'].includes(id)):[];p.parties=[];p.partyRequests=[];p.ballots=[];p.activeElectionId=null;p.seats=Array.from({length:25},(_,i)=>({id:'seat-'+(i+1),number:i+1,partyId:null,citizenRegistryId:null}));p.officers={speaker:null,deputyLeft:null,deputyRight:null};p.settings={partyApplicationsOpen:false,electionsOpen:false,electionsClosed:false};await writeState(st);res.json({ok:true});}catch(e){console.error('[PARLIAMENT_RESET]',e);res.status(500).json({error:'Unable to reset Parliament.'});}});
app.post('/api/parliament/assign-member',auth,async(req,res)=>{try{const st=req.state,p=ensureParliamentData(st),pos=parliamentPositionForUser(st,req.user.id);if(!req.isMainAdmin&&!['President of Parliament','Deputy President of Parliament'].includes(pos))return res.status(403).json({error:'Only Main Admin, President or Deputy President may assign MP status.'});const rec=(st.citizenRegistry||[]).find(x=>x.id===String(req.body?.citizenRegistryId||''));if(!rec)return res.status(404).json({error:'Citizen not found.'});const existing=p.seats.find(x=>x.citizenRegistryId===rec.id);if(!existing){if(Object.values(p.officers||{}).includes(rec.id))return res.status(409).json({error:'This citizen already holds a parliamentary leadership position.'});const vacant=p.seats.find(x=>!x.citizenRegistryId);if(!vacant)return res.status(409).json({error:'All 25 parliamentary seats are occupied. Remove an existing MP first.'});vacant.citizenRegistryId=rec.id;vacant.partyId=null;}rec.parliamentPosition='Member of Parliament';const u=st.users.find(x=>x.id===rec.userId);if(u){u.roleIds=Array.isArray(u.roleIds)?u.roleIds.filter(x=>!['parl-speaker','parl-deputy-speaker','parl-mp'].includes(x)):[];u.roleIds.push('parl-mp');}await writeState(st);res.json({ok:true,seatNumber:(existing||p.seats.find(x=>x.citizenRegistryId===rec.id)).number});}catch(e){console.error('[PARLIAMENT_ASSIGN]',e);res.status(500).json({error:'Unable to assign position.'});}});


function srLatin(value){
 const map={'А':'A','Б':'B','В':'V','Г':'G','Д':'D','Ђ':'Đ','Е':'E','Ж':'Ž','З':'Z','И':'I','Ј':'J','К':'K','Л':'L','Љ':'Lj','М':'M','Н':'N','Њ':'Nj','О':'O','П':'P','Р':'R','С':'S','Т':'T','Ћ':'Ć','У':'U','Ф':'F','Х':'H','Ц':'C','Ч':'Č','Џ':'Dž','Ш':'Š','а':'a','б':'b','в':'v','г':'g','д':'d','ђ':'đ','е':'e','ж':'ž','з':'z','и':'i','ј':'j','к':'k','л':'l','љ':'lj','м':'m','н':'n','њ':'nj','о':'o','п':'p','р':'r','с':'s','т':'t','ћ':'ć','у':'u','ф':'f','х':'h','ц':'c','ч':'č','џ':'dž','ш':'š'};
 return String(value||'').replace(/Љ|Њ|Џ|љ|њ|џ|[А-Яа-яЂђЈјЋћЏџШшЧчЖжЦц]/g,c=>map[c]||c).trim();
}
function electionResults(p){
 const totals={};for(const b of p.ballots||[]){if(b.electionId!==p.activeElectionId)continue;const key=[b.region,b.city,b.municipality,b.partyId].join('|');totals[key]=(totals[key]||0)+1;}
 return Object.entries(totals).map(([key,votes])=>{const [region,city,municipality,partyId]=key.split('|');return {region,city,municipality,partyId,votes};});
}
app.get('/api/parliament/locations',async(_req,res)=>{try{const response=await fetch('https://opendata.stat.gov.rs/data/WcfJsonRestService.Service1.svc/dataset/SIFOPS/1/json');if(!response.ok)throw Error('Official Statistical Office dataset unavailable.');const raw=await response.json();const regions={'RS110':'Belgrade Region','RS12':'Vojvodina Region','RS21':'Šumadija and Western Serbia','RS22':'Southern and Eastern Serbia','RS23':'Kosovo and Metohija'};const districts={'RS110':'City of Belgrade','RS121':'West Bačka District','RS122':'South Banat District','RS123':'South Bačka District','RS124':'North Banat District','RS125':'North Bačka District','RS126':'Central Banat District','RS127':'Srem District','RS211':'Zlatibor District','RS212':'Kolubara District','RS213':'Mačva District','RS214':'Moravica District','RS215':'Pomoravlje District','RS216':'Rasina District','RS217':'Raška District','RS218':'Šumadija District','RS221':'Bor District','RS222':'Braničevo District','RS223':'Zaječar District','RS224':'Jablanica District','RS225':'Nišava District','RS226':'Pirot District','RS227':'Podunavlje District','RS228':'Pčinja District','RS229':'Toplica District','RS231':'Kosovo-Mitrovica District','RS232':'Kosovo District','RS233':'Kosovo-Pomoravlje District','RS234':'Peć District','RS235':'Prizren District'};const entries=(raw||[]).filter(x=>x.IDNSTJ&&x.MBOPS&&!String(x.nOPS||'').startsWith('Град ')).map(x=>{const code=String(x.IDNSTJ),regionCode=code.slice(0,4)==='RS11'?'RS110':code.slice(0,3);return {id:String(x.MBOPS),name:srLatin(x.nOPS),regionCode,districtCode:code,district:districts[code]||districts[regionCode]||'Other'};});const data={source:'Statistical Office of the Republic of Serbia · SIFOPS',regions:Object.entries(regions).map(([code,name])=>({code,name})),districts:Object.entries(districts).map(([code,name])=>({code,name,regionCode:code==='RS110'?'RS110':code.slice(0,4)})),municipalities:entries};res.json(data);}catch(e){console.error('[PARLIAMENT_LOCATIONS]',e);res.status(502).json({error:'Official Serbia municipality list is temporarily unavailable.'});}});
app.post('/api/admin/parliament/election',auth,async(req,res)=>{try{if(!req.isMainAdmin)return res.status(403).json({error:'Main administrator only.'});const p=ensureParliamentData(req.state),action=String(req.body?.action||'');if(action==='open'){if(p.settings.electionsOpen)return res.status(409).json({error:'Voting is already open.'});p.activeElectionId=randomBytes(10).toString('hex');p.ballots=[];p.settings.electionsOpen=true;p.settings.electionsClosed=false;p.settings.electionOpenedAt=new Date().toISOString();}else if(action==='close'){if(!p.settings.electionsOpen)return res.status(409).json({error:'Voting is not open.'});p.settings.electionsOpen=false;p.settings.electionsClosed=true;p.settings.electionClosedAt=new Date().toISOString();}else return res.status(400).json({error:'Unknown election action.'});await writeState(req.state);res.json({ok:true,settings:p.settings});}catch(e){console.error('[PARLIAMENT_ELECTION_ADMIN]',e);res.status(500).json({error:'Unable to update election status.'});}});
app.get('/api/admin/parliament/results',auth,(req,res)=>{if(!req.isMainAdmin)return res.status(403).json({error:'Main administrator only.'});const p=ensureParliamentData(req.state);const rows=electionResults(p);res.json({open:!!p.settings.electionsOpen,closed:!!p.settings.electionsClosed,total:(p.ballots||[]).filter(x=>x.electionId===p.activeElectionId).length,results:rows});});

app.post('/api/citizen/profile-location',auth,async(req,res)=>{try{if(!(req.rawUser.accountType==='citizen'||req.rawUser.role==='Citizen'))return res.status(403).json({error:'Citizen account required.'});const record=citizenRecordForUser(req.state,req.user.id);if(!record)return res.status(404).json({error:'Verified citizen record not found.'});const regionCode=String(req.body?.regionCode||''),districtCode=String(req.body?.districtCode||''),municipality=String(req.body?.municipality||'').trim();if(!/^RS\d{2,3}$/.test(regionCode)||!/^RS\d{3}$/.test(districtCode)||!municipality)return res.status(400).json({error:'Choose a valid region, district and municipality.'});const response=await fetch('https://opendata.stat.gov.rs/data/WcfJsonRestService.Service1.svc/dataset/SIFOPS/1/json');if(!response.ok)throw Error('Official location data unavailable.');const rows=await response.json(),match=(rows||[]).find(x=>String(x.IDNSTJ||'')===districtCode&&srLatin(x.nOPS)===municipality);if(!match)return res.status(400).json({error:'Selected municipality does not belong to that district.'});const expectedRegion=districtCode==='RS110'?'RS110':districtCode.slice(0,4);if(expectedRegion!==regionCode)return res.status(400).json({error:'Selected district does not belong to that region.'});const regions={'RS110':'Belgrade Region','RS12':'Vojvodina Region','RS21':'Šumadija and Western Serbia','RS22':'Southern and Eastern Serbia','RS23':'Kosovo and Metohija'},districts={'RS110':'City of Belgrade','RS121':'West Bačka District','RS122':'South Banat District','RS123':'South Bačka District','RS124':'North Banat District','RS125':'North Bačka District','RS126':'Central Banat District','RS127':'Srem District','RS211':'Zlatibor District','RS212':'Kolubara District','RS213':'Mačva District','RS214':'Moravica District','RS215':'Pomoravlje District','RS216':'Rasina District','RS217':'Raška District','RS218':'Šumadija District','RS221':'Bor District','RS222':'Braničevo District','RS223':'Zaječar District','RS224':'Jablanica District','RS225':'Nišava District','RS226':'Pirot District','RS227':'Podunavlje District','RS228':'Pčinja District','RS229':'Toplica District','RS231':'Kosovo-Mitrovica District','RS232':'Kosovo District','RS233':'Kosovo-Pomoravlje District','RS234':'Peć District','RS235':'Prizren District'};record.rpLocation={regionCode,districtCode,region:regions[regionCode],district:districts[districtCode],municipality,updatedAt:new Date().toISOString()};await writeState(req.state);res.json({ok:true,location:record.rpLocation});}catch(e){console.error('[CITIZEN_LOCATION]',e);res.status(500).json({error:'Unable to save RP location.'});}});
app.post('/api/parliament/vote',auth,async(req,res)=>{try{const st=req.state,p=ensureParliamentData(st);if(!(req.rawUser.accountType==='citizen'||req.rawUser.role==='Citizen'))return res.status(403).json({error:'Citizen account required.'});if(!p.settings.electionsOpen||!p.activeElectionId)return res.status(403).json({error:'Voting is closed.'});const rec=citizenRecordForUser(st,req.user.id);if(!rec)return res.status(403).json({error:'Verified citizen record required.'});const robloxId=String(req.body?.robloxId||''),discordId=String(req.body?.discordId||'');if(robloxId!==String(rec.roblox?.id||'')||discordId!==String(rec.discord?.id||''))return res.status(403).json({error:'Entered IDs do not match your registered verified identities.'});if(!process.env.DISCORD_BOT_TOKEN)return res.status(503).json({error:'Discord verification is not configured.'});const [rr,dr]=await Promise.all([fetch('https://users.roblox.com/v1/users/'+encodeURIComponent(robloxId)),fetch('https://discord.com/api/v10/users/'+encodeURIComponent(discordId),{headers:{Authorization:'Bot '+process.env.DISCORD_BOT_TOKEN}})]);const [rp,dp]=await Promise.all([rr.json(),dr.json()]);if(!rr.ok||String(rp.id)!==robloxId||!dr.ok||String(dp.id)!==discordId)return res.status(400).json({error:'Roblox or Discord identity verification failed.'});const partyId=String(req.body?.partyId||''),party=p.parties.find(x=>x.id===partyId&&x.status==='approved');if(!party)return res.status(400).json({error:'Select an approved political party.'});const region=String(req.body?.region||'').trim(),city=String(req.body?.city||'').trim(),municipality=String(req.body?.municipality||'').trim();if(!region||!city||!municipality)return res.status(400).json({error:'Select your region, city/district and municipality.'});if(p.ballots.some(x=>x.electionId===p.activeElectionId&&x.userId===req.user.id))return res.status(409).json({error:'You have already voted in this election.'});p.ballots.push({id:randomBytes(12).toString('hex'),electionId:p.activeElectionId,userId:req.user.id,citizenRegistryId:rec.id,partyId,region,city,municipality,submittedAt:new Date().toISOString()});await writeState(st);res.status(201).json({ok:true});}catch(e){console.error('[PARLIAMENT_VOTE]',e);res.status(500).json({error:'Unable to record vote.'});}});

app.post('/api/login', async (req, res) => {
  try {
    const username = String(req.body?.username || '').trim().toLowerCase();
    const password = String(req.body?.password || '');
    if (!username || !password) return res.status(400).json({ error: 'Enter username and password.' });
    const state = await readState();
    const user = state.users.find(u => String(u.username || '').trim().toLowerCase() === username);
    if (!user || !(await verifyPassword(password, user))) return res.status(401).json({ error: 'Incorrect username or password.' });
    const portal=String(req.body?.portal||'government');
    if(!['government','army','citizen'].includes(portal))return res.status(400).json({error:'Unknown login portal.'});
    const armyAccount=user.role==='Soldier'||!!user.soldierId||user.accountType==='army';
    const governmentAccount=user.id===MAIN_ADMIN_USER_ID||user.role==='Royal Family'||user.role==='Government'||user.accountType==='government'||(state.ministryMembers||[]).some(x=>x.userId===user.id&&x.ministry==='government')||(state.roles||[]).some(r=>(user.roleIds||[]).includes(r.id)&&(r.ministries||[]).includes('government'));
    const citizenAccount=user.role==='Citizen'||user.accountType==='citizen';
    if(portal==='army'&&!armyAccount)return res.status(403).json({error:'This is not an Army account. Use Government or Citizen Login.'});
    if(portal==='government'&&(!governmentAccount||armyAccount||citizenAccount))return res.status(403).json({error:'Only Government and Royal Family accounts may use Government Login.'});
    if(portal==='citizen'&&!citizenAccount)return res.status(403).json({error:'This is not a Citizen account.'});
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
  const robloxId=String(req.body?.robloxId||''),discordId=String(req.body?.discordId||''),roblox=req.body?.roblox,discord=req.body?.discord;
  if(!/^\d{5,20}$/.test(robloxId)||!/^\d{17,20}$/.test(discordId)||String(roblox?.id)!==robloxId||String(discord?.id)!==discordId)return res.status(400).json({error:'Verify your Roblox and Discord IDs before creating a citizen account.'});
  if((state.citizenRegistry||[]).some(p=>p.roblox?.id===robloxId||p.discord?.id===discordId))return res.status(409).json({error:'One of these Roblox or Discord accounts is already connected.'});
  if(!process.env.DISCORD_BOT_TOKEN)return res.status(503).json({error:'Discord profile verification is not configured. Add DISCORD_BOT_TOKEN to Render Environment.'});
  const [rr,dr]=await Promise.all([fetch('https://users.roblox.com/v1/users/'+encodeURIComponent(robloxId)),fetch('https://discord.com/api/v10/users/'+encodeURIComponent(discordId),{headers:{Authorization:'Bot '+process.env.DISCORD_BOT_TOKEN}})]);
  const [rp,dp]=await Promise.all([rr.json(),dr.json()]);
  if(!rr.ok||!rp.name||!dr.ok||!dp.id)return res.status(400).json({error:'Roblox or Discord account could not be independently verified.'});
  const thumb=await fetch('https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds='+encodeURIComponent(robloxId)+'&size=150x150&format=Png&isCircular=true').then(x=>x.json()).catch(()=>({}));
  const discordAvatar=dp.avatar?'https://cdn.discordapp.com/avatars/'+dp.id+'/'+dp.avatar+(String(dp.avatar).startsWith('a_')?'.gif':'.png')+'?size=128':'https://cdn.discordapp.com/embed/avatars/'+(Number(BigInt(dp.id)>>22n)%6)+'.png';
  const verifiedRoblox={id:robloxId,username:rp.name,displayName:rp.displayName||rp.name,profileUrl:'https://www.roblox.com/users/'+robloxId+'/profile',avatarUrl:thumb?.data?.[0]?.imageUrl||''};
  const verifiedDiscord={id:discordId,username:dp.global_name||dp.username,displayName:dp.global_name||dp.username,profileUrl:'https://discord.com/users/'+discordId,avatarUrl:discordAvatar};
  const user={id:randomBytes(16).toString('hex'),username,display:username,role:'Citizen',permissions:[],roleIds:[],accountType:'citizen',createdAt:new Date().toISOString(),passwordHash:await hashPassword(password)};
  state.users.push(user);state.citizenRegistry=Array.isArray(state.citizenRegistry)?state.citizenRegistry:[];
  state.citizenRegistry.push({id:randomBytes(16).toString('hex'),userId:user.id,roblox:verifiedRoblox,discord:verifiedDiscord,accountTypes:['Citizen'],createdAt:new Date().toISOString()});
  state.audit=Array.isArray(state.audit)?state.audit:[];state.audit.unshift({id:randomBytes(8).toString('hex'),user:username,action:'CITIZEN_REGISTER',details:verifiedRoblox.username+' · '+verifiedDiscord.username,time:new Date().toISOString()});
  await writeState(state);issueSession(res,user);return res.status(201).json({user:publicUser(user)});
 }catch(err){console.error('[CITIZEN_REGISTER]',err);res.status(500).json({error:'Unable to create citizen account.'});}
});
app.post('/api/citizen/verify-identities',async(req,res)=>{
 try{
  const robloxId=String(req.body?.robloxId||'').trim(),discordId=String(req.body?.discordId||'').trim();
  if(!/^\d{5,20}$/.test(robloxId)||!/^\d{17,20}$/.test(discordId))return res.status(400).json({error:'Enter a valid numeric Roblox ID and Discord ID.'});
  if(!process.env.DISCORD_BOT_TOKEN)return res.status(503).json({error:'Discord profile verification is not configured. Add DISCORD_BOT_TOKEN to Render Environment.'});
  const [rr,dr]=await Promise.all([fetch('https://users.roblox.com/v1/users/'+encodeURIComponent(robloxId)),fetch('https://discord.com/api/v10/users/'+encodeURIComponent(discordId),{headers:{Authorization:'Bot '+process.env.DISCORD_BOT_TOKEN}})]);
  const [rp,dp]=await Promise.all([rr.json(),dr.json()]);
  if(!rr.ok||!rp.name)return res.status(404).json({error:'Roblox account was not found.'});
  if(!dr.ok||!dp.id)return res.status(404).json({error:dr.status===401||dr.status===403?'Discord bot cannot access this user. Check bot token and bot membership/access.':'Discord account was not found.'});
  const avatar=dp.avatar?'https://cdn.discordapp.com/avatars/'+dp.id+'/'+dp.avatar+(String(dp.avatar).startsWith('a_')?'.gif':'.png')+'?size=128':'https://cdn.discordapp.com/embed/avatars/'+(Number(BigInt(dp.id)>>22n)%6)+'.png';
  const thumb=await fetch('https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds='+encodeURIComponent(robloxId)+'&size=150x150&format=Png&isCircular=true').then(x=>x.json()).catch(()=>({}));
  const avatarUrl=thumb?.data?.[0]?.imageUrl||'';
  res.json({roblox:{id:robloxId,username:rp.name,displayName:rp.displayName||rp.name,profileUrl:'https://www.roblox.com/users/'+robloxId+'/profile',avatarUrl},discord:{id:discordId,username:dp.global_name||dp.username,displayName:dp.global_name||dp.username,profileUrl:'https://discord.com/users/'+discordId,avatarUrl:avatar}});
 }catch(err){console.error('[CITIZEN_IDENTITY_VERIFY]',err);res.status(502).json({error:'Identity verification service is temporarily unavailable.'});}
});
app.post('/api/admin/citizen-registry/:id/account',auth,async(req,res)=>{
 try{
  if(!(req.isMainAdmin||req.rawUser.role==='Royal Family'))return res.status(403).json({error:'Only Royal Family members can manage linked accounts.'});
  const state=req.state,record=(state.citizenRegistry||[]).find(x=>x.id===req.params.id);if(!record)return res.status(404).json({error:'Citizen registry entry not found.'});
  const type=String(req.body?.accountType||''),linkedId=String(req.body?.linkedAccountId||'');
  if(!['Citizen','Army','Government'].includes(type))return res.status(400).json({error:'Invalid account type.'});
  record.accountTypes=Array.isArray(record.accountTypes)?record.accountTypes.filter(x=>x!=='Citizen'&&x!=='Army'&&x!=='Government'):[];record.accountTypes.push(type);
  if(type==='Army'){
   const soldier=(state.soldiers||[]).find(x=>x.id===linkedId);if(!soldier)return res.status(404).json({error:'Army soldier account was not found.'});
   if(soldier.citizenRegistryId&&soldier.citizenRegistryId!==record.id)return res.status(409).json({error:'This soldier account is already linked.'});
   record.soldierId=soldier.id;soldier.citizenRegistryId=record.id;soldier.robloxId=record.roblox.id;soldier.discordId=record.discord.id;soldier.roblox=record.roblox.username;soldier.discord=record.discord.username;const su=(state.users||[]).find(u=>u.id===soldier.userId||u.soldierId===soldier.id);if(su){record.armyUserId=su.id;su.identityLinks={...(su.identityLinks||{}),robloxId:record.roblox.id,discordId:record.discord.id};}
  }else if(type==='Government'){
   const gov=(state.users||[]).find(u=>u.id===linkedId),ok=gov&&(gov.role==='Government'||gov.role==='Royal Family'||gov.accountType==='government'||(state.ministryMembers||[]).some(x=>x.userId===gov.id&&x.ministry==='government'));
   if(!ok)return res.status(404).json({error:'Government account was not found.'});record.governmentUserId=gov.id;gov.identityLinks={...(gov.identityLinks||{}),robloxId:record.roblox.id,discordId:record.discord.id};
  }
  record.updatedAt=new Date().toISOString();record.updatedBy=req.user.username;state.audit=Array.isArray(state.audit)?state.audit:[];state.audit.unshift({id:randomBytes(8).toString('hex'),user:req.user.username,action:'CITIZEN_ACCOUNT_LINK',details:record.roblox.username+' · '+type,time:new Date().toISOString()});await writeState(state);res.json({ok:true});
 }catch(err){console.error('[CITIZEN_ACCOUNT_ASSIGN]',err);res.status(500).json({error:'Unable to update citizen account.'});}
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
  state.citizenApplications.unshift(application);state.audit=Array.isArray(state.audit)?state.audit:[];state.audit.unshift({id:randomBytes(8).toString('hex'),user:req.user.username,action:'ARMY_APPLICATION_SUBMITTED',details:'Citizen submitted an Army application',time:new Date().toISOString()});await writeState(state);res.status(201).json({ok:true,application:{id:application.id,status:application.status}});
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
  if(!user||!(user.role==='Soldier'||user.soldierId))return res.redirect('/?authError=not_linked');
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
app.get('/api/state', auth, async (req, res) => {
  const copy = structuredClone(req.state);
  if (!(req.isMainAdmin || req.rawUser.role==='Royal Family')) { copy.citizenRegistry=(copy.citizenRegistry||[]).filter(x=>x.userId===req.user.id);copy.citizenApplications = (copy.citizenApplications || []).filter(a => a.userId === req.user.id);if(copy.parliament){copy.parliament.ballots=[];copy.parliament.partyRequests=(copy.parliament.partyRequests||[]).filter(x=>x.requestedBy===req.user.id);copy.parliament.parties=(copy.parliament.parties||[]).filter(x=>x.status==='approved'||x.leaderUserId===req.user.id);} }
  copy.users = copy.users.map(u => {
    if (req.isMainAdmin || req.rawUser.role==='Royal Family') { const {password,passwordHash,...safe}=u; return {...safe,isMainAdmin:u.id===MAIN_ADMIN_USER_ID||req.rawUser.role==='Royal Family',hasPassword:!!(password||passwordHash)}; }
    const { password, passwordHash, ...safe } = u;
    return safe;
  });
  await refreshCitizenAvatarFields(copy.citizenRegistry||[]);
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
    const validMinistries = new Set(['defence','foreign','economy','finance','propaganda','government','stateadmin','parliament']);
    const validPermissions = new Set(['*','announcements.manage','finance.manage','propaganda.manage','government.internal','soldiers.view','soldiers.manage','trainings.manage','deployments.manage','brigades.manage','ranks.manage','audit.view','parliament.manage','parliament.assign','parliament.view','parliament.party.manage']);
    if ((nextState.roles || []).some(role => !role.id || !String(role.name || '').trim() || !Array.isArray(role.ministries) || !role.ministries.length || role.ministries.some(m => !validMinistries.has(m)) || !Array.isArray(role.permissions) || !role.permissions.length || role.permissions.some(p => !validPermissions.has(p)))) {
      return res.status(400).json({ error: 'Role definition is invalid.' });
    }
    const accountAdmin=req.isMainAdmin||req.rawUser.role==='Royal Family';
    if (!accountAdmin) {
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
    if (accountAdmin) {
      // Hash any newly supplied or changed password before persisting account data.
      const oldUsers = new Map(req.state.users.map(u => [u.id, u]));
      for (const user of nextState.users) {
        const oldUser = oldUsers.get(user.id);
        if (oldUser?.passwordHash && !user.passwordHash) user.passwordHash = oldUser.passwordHash;
        if (typeof user.password === 'string' && user.password.length) {
          if (!oldUser || user.password !== oldUser.password || user.passwordHash !== oldUser.passwordHash) {
            user.passwordHash = await hashPassword(user.password);
          }
          delete user.password;
        }
      }
    }
    const changed=changedKeys(req.state,nextState).filter(k=>!['audit','siteStats'].includes(k));
    nextState.audit=Array.isArray(req.state.audit)?req.state.audit:[];
    const now=new Date().toISOString();
    for(const key of changed)nextState.audit.unshift({id:randomBytes(8).toString('hex'),user:req.user.username,action:'DATA_CHANGE',details:'Updated '+key,time:now,source:'server'});
    if(nextState.audit.length>10000)nextState.audit=nextState.audit.slice(0,10000);
    nextState.siteStats=req.state.siteStats||nextState.siteStats||{totalVisits:0,daily:{}};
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