// Kayron's Library — Cloudflare Worker: URLs assinadas para o R2
//
// O bucket `rick-comics` é PRIVADO. O navegador nunca recebe as chaves
// do R2: ele pede uma URL assinada (válida por poucos minutos) a este
// Worker, que antes confere o login no Supabase e garante que o caminho
// do arquivo é da pasta do próprio usuário: users/<uid>/<bookId>/...
//
// Variáveis/segredos (configurar no painel da Cloudflare, nunca no chat):
//   SUPABASE_URL          ex.: https://xxxx.supabase.co        (variável)
//   SUPABASE_ANON_KEY     chave "anon/public" do Supabase       (variável)
//   R2_ACCOUNT_ID         ID da conta Cloudflare                (variável)
//   R2_BUCKET             rick-comics                           (variável)
//   R2_ACCESS_KEY_ID      token S3 do R2 (Object Read & Write)  (segredo)
//   R2_SECRET_ACCESS_KEY  segredo do token S3 do R2             (segredo)
//   ALLOWED_ORIGINS       origens do app separadas por vírgula  (variável)
//                         ex.: https://kayrons-library.pages.dev
// IA nos livros (1.11.1, chaves SOMENTE como secrets do Worker):
//   GEMINI_API_KEY, GROQ_API_KEY, OPENROUTER_API_KEY   (segredos)
//   CLOUDFLARE_WORKERS_AI_TOKEN                        (segredo)
//   CLOUDFLARE_ACCOUNT_ID (opcional; sem ele usa R2_ACCOUNT_ID)
//   IA_GEMINI_MODEL / IA_GROQ_MODEL / IA_CLOUDFLARE_MODEL /
//   IA_OPENROUTER_MODEL   (variáveis opcionais p/ trocar modelo)
//
// Rotas (todas exigem header Authorization: Bearer <JWT do Supabase>):
//   POST /upload-url    { bookId, kind: "book"|"cover", ext, contentType }
//                       -> { url, key, expiresIn }
//   POST /download-url  { key } -> { url, expiresIn }
//   GET  /health        -> { ok: true }   (sem login, só para teste)
//   POST /ia-status     -> provedores configurados (sem segredos)
//   POST /ia-perguntar  { system, user } -> cadeia Gemini -> Groq ->
//                         Cloudflare -> OpenRouter, um cobre o outro
//
// Ponte Kindle/KOReader (1.5.14) — código de aparelho gerado no app
// (Ajustes > Kindle), validado por RPC no Supabase; nunca a senha da conta:
//   GET /opds                          catálogo OPDS (Basic: usuário qualquer, senha=código)
//   GET /opds/books[?collection=&q=]   livros (feed de aquisição)
//   GET /opds/collections              coleções
//   GET /opds/book/<id>/download       302 p/ URL assinada do R2
//   GET /opds/book/<id>/cover          302 p/ capa assinada
//   /kosync/*                          servidor KOSync (x-auth-user/x-auth-key=md5(código))
// Plugin KOReader (1.5.15, Basic: e-mail + código):
//   GET /kindle/books[?collection=&q=&continuar=1]  biblioteca + progresso
//   GET /kindle/collections                         coleções
//   GET /kindle/book/<id>/progress                  progresso (escala do app)
//   PUT /kindle/book/<id>/progress {page,total,percentage}  grava em progress

const EXPIRA_SEGUNDOS = 900; // 15 minutos
const EXTENSOES_LIVRO = ['cbz', 'cbr', 'zip', 'rar', 'pdf', 'epub'];
const EXTENSOES_CAPA = ['jpg', 'jpeg', 'png', 'webp', 'svg'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function corsHeaders(request, env) {
  const origem = request.headers.get('Origin') || '';
  const permitidas = (env.ALLOWED_ORIGINS || '')
    .split(',').map((s) => s.trim()).filter(Boolean);
  const liberada = permitidas.includes(origem) ? origem : (permitidas[0] || '');
  return {
    'Access-Control-Allow-Origin': liberada,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type',
    'Access-Control-Max-Age': '86400',
    Vary: 'Origin',
  };
}

function json(request, env, corpo, status = 200) {
  return new Response(JSON.stringify(corpo), {
    status,
    headers: { 'Content-Type': 'application/json', ...corsHeaders(request, env) },
  });
}

// Confere o JWT perguntando ao próprio Supabase quem é o usuário.
// Assim não precisamos guardar segredo de assinatura aqui.
async function usuarioLogado(request, env) {
  const auth = request.headers.get('Authorization') || '';
  if (!auth.startsWith('Bearer ')) return null;
  const resp = await fetch(`${env.SUPABASE_URL}/auth/v1/user`, {
    headers: { Authorization: auth, apikey: env.SUPABASE_ANON_KEY },
  });
  if (!resp.ok) return null;
  const user = await resp.json().catch(() => null);
  return user && user.id ? user : null;
}

// --- Assinatura SigV4 (formato S3) para URL pré-assinada do R2 ---
async function sha256Hex(texto) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(texto));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function hmac(chave, texto) {
  const key = await crypto.subtle.importKey(
    'raw', typeof chave === 'string' ? new TextEncoder().encode(chave) : chave,
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return crypto.subtle.sign('HMAC', key, new TextEncoder().encode(texto));
}

async function urlAssinada(env, metodo, key) {
  const host = `${env.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`;
  const caminho = `/${env.R2_BUCKET}/${key.split('/').map(encodeURIComponent).join('/')}`;
  const agora = new Date();
  const data = agora.toISOString().slice(0, 10).replace(/-/g, '');
  const carimbo = agora.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const escopo = `${data}/auto/s3/aws4_request`;

  const params = new URLSearchParams({
    'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
    'X-Amz-Credential': `${env.R2_ACCESS_KEY_ID}/${escopo}`,
    'X-Amz-Date': carimbo,
    'X-Amz-Expires': String(EXPIRA_SEGUNDOS),
    'X-Amz-SignedHeaders': 'host',
  });
  params.sort();

  const pedidoCanonico = [
    metodo, caminho, params.toString(),
    `host:${host}\n`, 'host', 'UNSIGNED-PAYLOAD',
  ].join('\n');
  const paraAssinar = [
    'AWS4-HMAC-SHA256', carimbo, escopo, await sha256Hex(pedidoCanonico),
  ].join('\n');

  let chave = await hmac(`AWS4${env.R2_SECRET_ACCESS_KEY}`, data);
  chave = await hmac(chave, 'auto');
  chave = await hmac(chave, 's3');
  chave = await hmac(chave, 'aws4_request');
  const assinaturaBuf = await hmac(chave, paraAssinar);
  const assinatura = [...new Uint8Array(assinaturaBuf)]
    .map((b) => b.toString(16).padStart(2, '0')).join('');

  return `https://${host}${caminho}?${params.toString()}&X-Amz-Signature=${assinatura}`;
}

// --- Ponte Kindle/KOReader: OPDS + KOSync ---
const MIME_LIVRO = {
  epub: 'application/epub+zip', pdf: 'application/pdf',
  cbz: 'application/x-cbz', cbr: 'application/x-cbr',
  zip: 'application/zip', rar: 'application/vnd.rar',
};
function escXml(s) {
  return String(s ?? '').replace(/[<>&'"]/g, (c) =>
    ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', "'": '&apos;', '"': '&quot;' }[c]));
}
async function rpc(env, nome, args) {
  const resp = await fetch(`${env.SUPABASE_URL}/rest/v1/rpc/${nome}`, {
    method: 'POST',
    headers: {
      apikey: env.SUPABASE_ANON_KEY,
      Authorization: `Bearer ${env.SUPABASE_ANON_KEY}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(args),
  });
  if (!resp.ok) return null;
  return resp.json().catch(() => null);
}
// OPDS: Basic com senha = código do aparelho. KOSync: x-auth-key = md5(código).
// Nos dois casos mandamos sha256(...) pra RPC, que confere com o hash guardado.
async function hashKindle(request) {
  const auth = request.headers.get('Authorization') || '';
  if (auth.startsWith('Basic ')) {
    try {
      const dec = atob(auth.slice(6));
      const senha = dec.slice(dec.indexOf(':') + 1);
      if (senha) return sha256Hex(senha);
    } catch { /* cai no 401 */ }
    return null;
  }
  const chave = (request.headers.get('x-auth-key') || '').trim().toLowerCase();
  if (/^[0-9a-f]{32}$/.test(chave)) return sha256Hex(chave);
  return null;
}
function feedOpds(titulo, idFeed, entradas, self) {
  const agora = new Date().toISOString();
  return new Response(
    `<?xml version="1.0" encoding="UTF-8"?>\n` +
    `<feed xmlns="http://www.w3.org/2005/Atom" xmlns:opds="http://opds-spec.org/2010/catalog">` +
    `<id>${escXml(idFeed)}</id><title>${escXml(titulo)}</title><updated>${agora}</updated>` +
    `<link rel="self" href="${escXml(self)}" type="application/atom+xml;profile=opds-catalog"/>` +
    `<link rel="start" href="/opds" type="application/atom+xml;profile=opds-catalog"/>` +
    entradas + `</feed>`,
    { headers: { 'Content-Type': 'application/atom+xml;profile=opds-catalog;kind=acquisition' } });
}
function entradaNav(titulo, href, resumo) {
  return `<entry><id>urn:kayrons:${escXml(href)}</id><title>${escXml(titulo)}</title>` +
    `<updated>${new Date().toISOString()}</updated>` +
    (resumo ? `<summary>${escXml(resumo)}</summary>` : '') +
    `<link rel="subsection" href="${escXml(href)}" type="application/atom+xml;profile=opds-catalog"/></entry>`;
}
function entradaLivro(l) {
  const formato = String(l.format || '').toLowerCase();
  const titulo = [l.series, l.issue_number ? '#' + l.issue_number : '', l.title]
    .filter(Boolean).join(' — ') || l.title || 'Sem título';
  return `<entry><id>urn:kayrons:book:${escXml(l.id)}</id>` +
    `<title>${escXml(titulo)}</title>` +
    `<updated>${escXml(l.updated_at || new Date().toISOString())}</updated>` +
    (l.series ? `<link rel="collection" title="${escXml(l.series)}" href="/opds/books?q=${encodeURIComponent(l.series)}" type="application/atom+xml;profile=opds-catalog"/>` : '') +
    (l.cover_key ? `<link rel="http://opds-spec.org/image" href="/opds/book/${l.id}/cover" type="image/jpeg"/>` +
      `<link rel="http://opds-spec.org/image/thumbnail" href="/opds/book/${l.id}/cover" type="image/jpeg"/>` : '') +
    `<link rel="http://opds-spec.org/acquisition" href="/opds/book/${l.id}/download.${formato || 'bin'}" ` +
    `type="${MIME_LIVRO[formato] || 'application/octet-stream'}"/></entry>`;
}
async function rotaKindle(request, env, url) {
  const caminho = url.pathname;
  const ehOpds = caminho === '/opds' || caminho.startsWith('/opds/');
  const ehKosync = caminho === '/kosync' || caminho.startsWith('/kosync/');
  // 1.5.15: API JSON do plugin KOReader (mesmo código de aparelho, Basic).
  const ehPlugin = caminho === '/kindle' || caminho.startsWith('/kindle/');
  if (!ehOpds && !ehKosync && !ehPlugin) return null;

  if (ehKosync && caminho === '/kosync/users/create' && request.method === 'POST') {
    return new Response(JSON.stringify({
      message: 'Use Login (não Register) com o código gerado no app Kayron\'s Library.',
    }), { status: 400, headers: { 'Content-Type': 'application/json' } });
  }

  const hash = await hashKindle(request);
  const userId = hash ? await rpc(env, 'kindle_autenticar', { p_hash: hash }) : null;
  if (!userId) {
    if (ehOpds || ehPlugin) {
      return new Response('Código do Kindle inválido', {
        status: 401,
        headers: { 'WWW-Authenticate': 'Basic realm="Kayron\'s Library"', 'Content-Type': 'text/plain' },
      });
    }
    return new Response(JSON.stringify({ message: 'Unauthorized' }),
      { status: 401, headers: { 'Content-Type': 'application/json' } });
  }

  if (ehOpds) {
    if (request.method !== 'GET') return new Response('Método não permitido', { status: 405 });
    if (caminho === '/opds' || caminho === '/opds/') {
      return feedOpds("Kayron's Library", 'urn:kayrons:root',
        entradaNav('📚 Todos os livros', '/opds/books') +
        entradaNav('🗂️ Coleções', '/opds/collections'), '/opds');
    }
    if (caminho === '/opds/collections') {
      const cols = await rpc(env, 'kindle_colecoes', { p_hash: hash }) || [];
      return feedOpds('Coleções', 'urn:kayrons:collections',
        cols.map((c) => entradaNav(c.name,
          `/opds/books?collection=${c.id}`, `${c.total} livro(s)`)).join(''),
        '/opds/collections');
    }
    if (caminho === '/opds/books') {
      const livros = await rpc(env, 'kindle_livros', {
        p_hash: hash,
        p_collection: url.searchParams.get('collection') || null,
        p_q: url.searchParams.get('q') || null,
      }) || [];
      return feedOpds('Livros', 'urn:kayrons:books',
        livros.map(entradaLivro).join(''), caminho + url.search);
    }
    const m = caminho.match(/^\/opds\/book\/([0-9a-f-]{36})\/(download(?:\.[a-z0-9]+)?|cover)$/i);
    if (m) {
      const linhas = await rpc(env, 'kindle_livro', { p_hash: hash, p_book: m[1] }) || [];
      const livro = linhas[0];
      const key = livro && (m[2] === 'cover' ? livro.cover_key : livro.file_key);
      if (!key || !key.startsWith(`users/${userId}/`) || key.includes('..')) {
        return new Response('Livro não encontrado', { status: 404 });
      }
      return Response.redirect(await urlAssinada(env, 'GET', key), 302);
    }
    return new Response('Rota OPDS não encontrada', { status: 404 });
  }

  // Plugin KOReader (1.5.15): biblioteca/capas/coleções + progresso que
  // grava na MESMA tabela progress do app (sync app <-> Kindle de verdade).
  if (ehPlugin) {
    const jsonPlugin = (corpo, status = 200) => new Response(JSON.stringify(corpo),
      { status, headers: { 'Content-Type': 'application/json' } });
    const epoch = (iso) => iso ? Math.floor(new Date(iso).getTime() / 1000) : null;
    const progressoJson = (p) => p && ({
      book_id: p.book_id, format: p.format, page_count: p.page_count,
      current_page: p.current_page,
      percentage: p.percentage == null ? null : Number(p.percentage),
      source: p.source || null,
      last_read_at: epoch(p.last_read_at), updated_at: epoch(p.updated_at),
    });
    if (caminho === '/kindle/books' && request.method === 'GET') {
      const livros = await rpc(env, 'kindle_biblioteca', {
        p_hash: hash,
        p_collection: url.searchParams.get('collection') || null,
        p_q: url.searchParams.get('q') || null,
        p_continuar: url.searchParams.get('continuar') === '1',
      });
      if (!livros) return jsonPlugin({ erro: 'biblioteca indisponível (SQL 1.5.15 rodado?)' }, 502);
      return jsonPlugin({ books: livros.map((l) => ({
        id: l.id, title: l.title, series: l.series, issue_number: l.issue_number,
        format: l.format, page_count: l.page_count,
        file_size_bytes: l.file_size_bytes, has_cover: !!l.has_cover,
        is_read: !!l.is_read, current_page: l.current_page,
        percentage: l.percentage == null ? null : Number(l.percentage),
        last_read_at: epoch(l.last_read_at),
        progress_updated_at: epoch(l.progress_updated_at),
        download_path: `/opds/book/${l.id}/download.${String(l.format || 'bin').toLowerCase()}`,
        cover_path: l.has_cover ? `/opds/book/${l.id}/cover` : null,
      })) });
    }
    if (caminho === '/kindle/collections' && request.method === 'GET') {
      const cols = await rpc(env, 'kindle_colecoes', { p_hash: hash });
      if (!cols) return jsonPlugin({ erro: 'coleções indisponíveis' }, 502);
      return jsonPlugin({ collections: cols });
    }
    const mProg = caminho.match(/^\/kindle\/book\/([0-9a-f-]{36})\/progress$/i);
    if (mProg && request.method === 'GET') {
      const linhas = await rpc(env, 'kindle_progresso_ler',
        { p_hash: hash, p_book: mProg[1] });
      if (!linhas || !linhas[0]) return jsonPlugin({ erro: 'livro não encontrado' }, 404);
      return jsonPlugin(progressoJson(linhas[0]));
    }
    if (mProg && (request.method === 'PUT' || request.method === 'POST')) {
      let corpo;
      try { corpo = await request.json(); } catch { return jsonPlugin({ erro: 'JSON inválido' }, 400); }
      const page = Number(corpo && corpo.page);
      const total = Number(corpo && corpo.total);
      const percentage = corpo && corpo.percentage != null ? Number(corpo.percentage) : null;
      if (!Number.isFinite(page) || page < 1 ||
          (percentage != null && (!Number.isFinite(percentage) || percentage < 0 || percentage > 1))) {
        return jsonPlugin({ erro: 'page/percentage inválidos' }, 400);
      }
      const linhas = await rpc(env, 'kindle_progresso_gravar', {
        p_hash: hash, p_book: mProg[1],
        p_ko_page: Math.round(page),
        p_ko_total: Number.isFinite(total) && total > 0 ? Math.round(total) : null,
        p_percentage: percentage,
      });
      if (!linhas || !linhas[0]) return jsonPlugin({ erro: 'livro não encontrado' }, 404);
      return jsonPlugin(progressoJson(linhas[0]));
    }
    return jsonPlugin({ erro: 'rota do plugin não encontrada' }, 404);
  }

  // KOSync
  const jsonKosync = (corpo, status = 200) => new Response(JSON.stringify(corpo),
    { status, headers: { 'Content-Type': 'application/json' } });
  if (caminho === '/kosync/users/auth' && request.method === 'GET') {
    return jsonKosync({ authorized: 'OK' });
  }
  if (caminho === '/kosync/syncs/progress' && request.method === 'PUT') {
    let corpo;
    try { corpo = await request.json(); } catch { return jsonKosync({ message: 'Invalid request' }, 400); }
    if (!corpo || typeof corpo.document !== 'string' || !corpo.document ||
        corpo.percentage === undefined || Number.isNaN(Number(corpo.percentage))) {
      return jsonKosync({ message: 'Invalid request' }, 400);
    }
    const gravado = await rpc(env, 'kosync_gravar', {
      p_hash: hash, p_document: corpo.document,
      p_progress: String(corpo.progress ?? ''),
      p_percentage: Number(corpo.percentage),
      p_device: corpo.device || null, p_device_id: corpo.device_id || null,
    });
    if (!gravado) return jsonKosync({ message: 'Unauthorized' }, 401);
    return jsonKosync({
      document: corpo.document,
      timestamp: Math.floor(new Date(gravado).getTime() / 1000),
    });
  }
  const mGet = caminho.match(/^\/kosync\/syncs\/progress\/(.+)$/);
  if (mGet && request.method === 'GET') {
    const linhas = await rpc(env, 'kosync_ler',
      { p_hash: hash, p_document: decodeURIComponent(mGet[1]) }) || [];
    const p = linhas[0];
    if (!p) return jsonKosync({});
    return jsonKosync({
      document: p.document, progress: p.progress,
      percentage: Number(p.percentage), device: p.device,
      device_id: p.device_id,
      timestamp: Math.floor(new Date(p.updated_at).getTime() / 1000),
    });
  }
  return jsonKosync({ message: 'Not found' }, 404);
}


// --- 1.6.3: proxy de metadados (ComicVine/MangaDex/AniList/Google/OL) ---
// Navegador morria: CORS (CV/AniList), 403 (MangaDex), 429 (Google).
// Autenticado (JWT), cache 7d por fonte+consulta (chave CV fora do cache),
// retry/backoff em 429/5xx. Chave CV vem do corpo, nunca logada/guardada.
const META_FONTES = {
  comicvine: (q, autor, key) => key
    ? `https://comicvine.gamespot.com/api/search/?api_key=${encodeURIComponent(key)}&format=json&resources=issue,volume&limit=8&query=${encodeURIComponent(q)}` : null,
  mangadex: (q) => `https://api.mangadex.org/manga?title=${encodeURIComponent(q)}&limit=6&includes[]=cover_art&includes[]=author&contentRating[]=safe&contentRating[]=suggestive`,
  googlebooks: (q, autor) => `https://www.googleapis.com/books/v1/volumes?q=${encodeURIComponent('intitle:' + q + (autor ? ' inauthor:' + autor : ''))}&maxResults=8&printType=books&langRestrict=pt`,
  brasilapi: (q) => `https://brasilapi.com.br/api/isbn/v1/${encodeURIComponent(q)}`,
  openlibrary: (q, autor) => `https://openlibrary.org/search.json?title=${encodeURIComponent(q)}${autor ? '&author=' + encodeURIComponent(autor) : ''}&limit=8&fields=title,author_name,first_publish_year,publisher,cover_i,isbn,subject,language,number_of_pages_median`,
};
async function rotaMetaProxy(request, env, url) {
  if (url.pathname !== '/meta-proxy' || request.method !== 'POST') return null;
  const user = await usuarioLogado(request, env);
  if (!user) return json(request, env, { erro: 'login inválido ou expirado' }, 401);
  let corpo; try { corpo = await request.json(); } catch {
    return json(request, env, { erro: 'JSON inválido' }, 400); }
  const src = String(corpo.src || ''), q = String(corpo.q || '').slice(0, 200);
  if (!q || !(src in META_FONTES || src === 'anilist'))
    return json(request, env, { erro: 'fonte/consulta inválida' }, 400);
  const cacheKey = new Request(
    `https://meta-cache.kayrons/${src}/${await sha256Hex(q.toLowerCase() + '|' + (corpo.autor || ''))}`);
  const cache = caches.default;
  const hit = await cache.match(cacheKey);
  if (hit) {
    const texto = await hit.text();
    let neg = null; try { neg = JSON.parse(texto); } catch {}
    if (neg && neg.__meta_erro) return json(request, env,
      { erro: `${src} respondeu ${neg.__meta_erro} (cache negativo)` }, 502);
    return new Response(texto, { headers: {
      'Content-Type': 'application/json', ...corsHeaders(request, env) } });
  }
  let ultimoStatus = 0;
  for (let tentativa = 0; tentativa < 2; tentativa++) {
    if (tentativa) await new Promise((r) => setTimeout(r, 700));
    let resp;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 6000);
    try {
      if (src === 'anilist') {
        resp = await fetch('https://graphql.anilist.co', { method: 'POST', signal: ctrl.signal,
          headers: { 'Content-Type': 'application/json', 'User-Agent': 'KayronsLibrary/1.6.5' },
          body: JSON.stringify({ query: 'query($s:String){Page(perPage:6){media(search:$s,type:MANGA){title{romaji english}description(asHtml:false)startDate{year}genres coverImage{large}staff(perPage:3){edges{node{name{full}}}}}}}', variables: { s: q } }) });
      } else {
        const alvo = META_FONTES[src](q, String(corpo.autor || ''), String(corpo.key || ''));
        if (!alvo) return json(request, env, { erro: 'sem chave ComicVine' }, 400);
        resp = await fetch(alvo, { signal: ctrl.signal, headers: {
          'User-Agent': 'KayronsLibrary/1.6.5 (biblioteca pessoal)',
          Accept: 'application/json' } });
      }
    } catch { ultimoStatus = 504; continue; } finally { clearTimeout(timer); }
    ultimoStatus = resp.status;
    if ([403, 420, 429].includes(resp.status)) {
      const ttl = src === 'comicvine' ? 3600 : 1800;
      await cache.put(cacheKey, new Response(JSON.stringify({ __meta_erro: resp.status }),
        { headers: { 'Content-Type': 'application/json', 'Cache-Control': `public, max-age=${ttl}` } }));
      return json(request, env, { erro: `${src} respondeu ${resp.status} (limite; pausado)` }, 502);
    }
    if (resp.status >= 500) continue;
    if (!resp.ok) return json(request, env,
      { erro: `${src} respondeu ${resp.status}` }, 502);
    const texto = await resp.text();
    await cache.put(cacheKey, new Response(texto, { headers: {
      'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=604800' } }));
    return new Response(texto, { headers: {
      'Content-Type': 'application/json', ...corsHeaders(request, env) } });
  }
  return json(request, env,
    { erro: `${src} indisponível (${ultimoStatus}) após retries` }, 502);
}


// 1.11.1 IA nos livros com chaves no servidor: o app/web nunca ve
// chave nenhuma. A cadeia le os secrets do env do Worker, exige o
// login Supabase existente e um provedor cobre o outro em quota,
// chave recusada, modelo fora do ar ou timeout. Status devolve so
// configurado/sim-nao + modelo, nunca valor de segredo.
function iaProvedoresServidor(env) {
  const contaCf = String(env.CLOUDFLARE_ACCOUNT_ID || env.R2_ACCOUNT_ID || '');
  return [
    { id: 'gemini', nome: 'Gemini Flash (Google)',
      modelo: env.IA_GEMINI_MODEL || 'gemini-2.5-flash',
      chave: env.GEMINI_API_KEY || '' },
    { id: 'groq', nome: 'Groq',
      modelo: env.IA_GROQ_MODEL || 'llama-3.3-70b-versatile',
      chave: env.GROQ_API_KEY || '' },
    { id: 'cloudflare', nome: 'Cloudflare Workers AI',
      modelo: env.IA_CLOUDFLARE_MODEL || '@cf/meta/llama-3.3-70b-instruct-fp8-fast',
      chave: env.CLOUDFLARE_WORKERS_AI_TOKEN || env.CLOUDFLARE_API_TOKEN || '',
      conta: contaCf },
    { id: 'openrouter', nome: 'OpenRouter (modelos free)',
      modelo: env.IA_OPENROUTER_MODEL || 'openrouter/free',
      chave: env.OPENROUTER_API_KEY || '' },
  ].map((p) => ({ ...p,
    configurado: !!p.chave && (p.id !== 'cloudflare' || /^[a-f0-9]{32}$/i.test(p.conta)) }));
}
function iaStatusPublico(env) {
  const cadeia = iaProvedoresServidor(env).map((p) => ({
    id: p.id, nome: p.nome, modelo: p.modelo, configurado: p.configurado }));
  return { ok: true, cadeia,
    configurados: cadeia.filter((p) => p.configurado).length };
}
async function rotaIaStatus(request, env, url) {
  if (url.pathname !== '/ia-status' || request.method !== 'POST') return null;
  const user = await usuarioLogado(request, env);
  if (!user) return json(request, env, { erro: 'login inválido ou expirado' }, 401);
  return json(request, env, iaStatusPublico(env));
}
function iaDetalheErro(dados, segredos) {
  let detalhe = '';
  if (dados && dados.error) detalhe = dados.error.message || dados.error;
  if (!detalhe && dados && dados.errors && dados.errors[0])
    detalhe = dados.errors[0].message || '';
  detalhe = String(detalhe || '');
  for (const segredo of segredos) {
    if (segredo) detalhe = detalhe.split(segredo).join('[oculto]');
  }
  return detalhe.replace(/\s+/g, ' ').trim().slice(0, 240);
}
function iaErroProvedor(status, dados, segredos) {
  const detalhe = iaDetalheErro(dados, segredos);
  const base = status === 429 ? 'quota/limite do grátis atingido (429)'
    : (status === 401 || status === 403) ? 'chave do servidor recusada (' + status + ')'
    : status === 404 ? 'modelo não encontrado (404)'
    : 'HTTP ' + status;
  return base + (detalhe ? ': ' + detalhe : '');
}
function iaTextoResposta(id, dados) {
  if (!dados) return '';
  if (id === 'gemini') {
    const c = dados.candidates && dados.candidates[0];
    return ((c && c.content && c.content.parts) || [])
      .map((parte) => parte.text || '').join('').trim();
  }
  if (id === 'cloudflare') {
    const r = dados.result || dados;
    return String((r && r.response) || '').trim();
  }
  const m = dados.choices && dados.choices[0] && dados.choices[0].message;
  return String((m && m.content) || '').trim();
}
async function iaFetchServidor(url, opcoes, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs || 40000);
  try {
    const resp = await fetch(url, { ...opcoes, signal: ctrl.signal });
    const dados = await resp.json().catch(() => ({}));
    return { status: resp.status, ok: resp.ok, dados };
  } catch (e) {
    throw new Error(e && e.name === 'AbortError'
      ? 'tempo esgotado' : 'sem conexão com o provedor');
  } finally { clearTimeout(timer); }
}
async function iaChamarServidor(p, system, userMsg, env, maxTokens) {
  const limiteTokens = Math.max(200, Math.min(4000, Math.round(+maxTokens || 900)));
  /* sanitiza contra TODOS os secrets, nao so o do provedor atual */
  const segredos = [env.GEMINI_API_KEY, env.GROQ_API_KEY,
    env.CLOUDFLARE_WORKERS_AI_TOKEN, env.CLOUDFLARE_API_TOKEN,
    env.OPENROUTER_API_KEY].filter(Boolean);
  let r;
  if (p.id === 'gemini') {
    r = await iaFetchServidor(
      'https://generativelanguage.googleapis.com/v1beta/models/' +
        encodeURIComponent(p.modelo) + ':generateContent',
      { method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-goog-api-key': p.chave },
        body: JSON.stringify({ systemInstruction: { parts: [{ text: system }] },
          contents: [{ role: 'user', parts: [{ text: userMsg }] }],
          generationConfig: { temperature: 0.2, maxOutputTokens: limiteTokens } }) });
  } else if (p.id === 'cloudflare') {
    r = await iaFetchServidor(
      `https://api.cloudflare.com/client/v4/accounts/${p.conta}/ai/run/${p.modelo}`,
      { method: 'POST',
        headers: { 'Content-Type': 'application/json',
          Authorization: `Bearer ${p.chave}` },
        body: JSON.stringify({ max_tokens: limiteTokens, temperature: 0.2,
          messages: [{ role: 'system', content: system },
                     { role: 'user', content: userMsg }] }) });
    if (r.ok && r.dados && r.dados.success === false)
      throw new Error(iaErroProvedor(r.status, r.dados, segredos));
  } else {
    const url = p.id === 'groq'
      ? 'https://api.groq.com/openai/v1/chat/completions'
      : 'https://openrouter.ai/api/v1/chat/completions';
    const headers = { 'Content-Type': 'application/json',
      Authorization: `Bearer ${p.chave}` };
    if (p.id === 'openrouter') {
      headers['HTTP-Referer'] = env.IA_HTTP_REFERER ||
        'https://kayrons-library.richard-kayron15.workers.dev';
      headers['X-Title'] = "Kayron's Library";
    }
    r = await iaFetchServidor(url, { method: 'POST', headers,
      body: JSON.stringify({ model: p.modelo, temperature: 0.2, max_tokens: limiteTokens,
        messages: [{ role: 'system', content: system },
                   { role: 'user', content: userMsg }] }) });
  }
  if (!r.ok) throw new Error(iaErroProvedor(r.status, r.dados, segredos));
  const texto = iaTextoResposta(p.id, r.dados);
  if (!texto) throw new Error('resposta vazia');
  return texto;
}

// 1.12.5 metadados JSON: resposta curta/invalida NAO encerra a
// chamada — registra provedor/motivo e tenta o proximo na mesma
// requisicao. Cloudflare (15 caracteres no teste real) vai por
// ultimo neste formato; ordem Gemini -> Groq -> OpenRouter -> CF.
function iaValidarJsonMetadados(texto, ids) {
  const t = String(texto || '').trim();
  if (t.length < 80)
    return 'resposta curta demais (' + t.length + ' caracteres)';
  const candidatos = [t];
  const ini = Math.min(...['{','['].map((c) => {
    const i = t.indexOf(c); return i < 0 ? 1e9 : i; }));
  const fim = Math.max(t.lastIndexOf('}'), t.lastIndexOf(']'));
  if (ini < 1e9 && fim > ini) candidatos.push(t.slice(ini, fim + 1));
  let dados = null;
  for (const c of candidatos) {
    try { dados = JSON.parse(c.replace(/,\s*([}\]])/g, '$1')); break; }
    catch (e) { /* tenta proximo trecho */ }
  }
  if (!dados) return 'sem JSON válido (' + t.length + ' caracteres)';
  let lista = Array.isArray(dados) ? dados
    : (dados.livros || dados.books || dados.resultados || dados.items);
  if (!Array.isArray(lista) && dados && typeof dados === 'object' &&
      (dados.titulo || dados.title || dados.sinopse || dados.synopsis))
    lista = [dados];
  if (!Array.isArray(lista) || !lista.length)
    return 'JSON sem lista de livros (' + t.length + ' caracteres)';
  const uteis = lista.filter((x) => x && typeof x === 'object' &&
    String(x.titulo || x.title || x.autor || x.author ||
      x.sinopse || x.synopsis || '').trim());
  if (!uteis.length)
    return 'JSON sem campos aproveitáveis (' + t.length + ' caracteres)';
  const esperados = (Array.isArray(ids) ? ids : []).map(String);
  if (esperados.length) {
    const comId = uteis.filter((x) => x.id != null || x.livroId != null);
    if (comId.length && !comId.some((x) =>
        esperados.includes(String(x.id != null ? x.id : x.livroId))))
      return 'ids devolvidos não batem com livros enviados';
  }
  return '';
}
function iaOrdemProvedores(prontos, formatoJson) {
  if (!formatoJson) return prontos;
  const ordem = ['gemini', 'groq', 'openrouter', 'cloudflare'];
  return [...prontos].sort((a, b) =>
    ordem.indexOf(a.id) - ordem.indexOf(b.id));
}
async function rotaIaPerguntar(request, env, url) {
  if (url.pathname !== '/ia-perguntar' || request.method !== 'POST') return null;
  const user = await usuarioLogado(request, env);
  if (!user) return json(request, env, { erro: 'login inválido ou expirado' }, 401);
  let corpo; try { corpo = await request.json(); } catch {
    return json(request, env, { erro: 'JSON inválido' }, 400); }
  const system = String(corpo.system || '').slice(0, 4000);
  const userMsg = String(corpo.user || '').slice(0, 60000);
  if (!userMsg.trim()) return json(request, env, { erro: 'pergunta vazia' }, 400);
  const formatoJson = corpo.formato === 'json-metadados' ||
    corpo.validarJson === true;
  const prontos = iaOrdemProvedores(
    iaProvedoresServidor(env).filter((p) => p.configurado), formatoJson);
  if (!prontos.length) return json(request, env, {
    erro: 'IA do servidor ainda não configurada (nenhum secret de provedor no Worker).',
    ...iaStatusPublico(env) }, 503);
  const falhas = [];
  for (const p of prontos) {
    try {
      const texto = await iaChamarServidor(p, system, userMsg, env, corpo.maxTokens);
      if (formatoJson) {
        const motivo = iaValidarJsonMetadados(texto, corpo.ids);
        if (motivo) {
          falhas.push(p.nome + ': ' + motivo + ' — tentando próximo provedor');
          continue;
        }
      }
      return json(request, env, { texto, provedor: p.nome, provedorId: p.id,
        modelo: p.modelo, falhas });
    } catch (e) {
      falhas.push(p.nome + ': ' + String((e && e.message) || e));
    }
  }
  return json(request, env, {
    erro: 'Todos os provedores do servidor falharam — ' + falhas.join(' · '),
    falhas }, 502);
}


// 1.12.0 OCR de HQ na nuvem: recebe UMA pagina (imagem reduzida pelo
// app, base64), exige login, e le os baloes pela cadeia de visao
// Gemini -> OpenRouter -> Groq (modelos de texto puro nao leem
// imagem; Cloudflare texto fica fora, sem fingir). Um cobre o outro
// em quota/erro. Devolve so o texto transcrito, sem guardar imagem.
const IA_OCR_PROMPT = 'Transcreva TODO o texto visível nesta página de quadrinhos, na ordem de leitura: balões de fala, caixas de narração, letreiros e onomatopeias relevantes. Mantenha o idioma original. Não descreva a arte, não resuma, não invente texto. Se não houver texto legível, responda apenas: [sem texto legível]';
function iaProvedoresVisao(env) {
  const base = iaProvedoresServidor(env);
  const modelos = {
    gemini: env.IA_GEMINI_VISION_MODEL || env.IA_GEMINI_MODEL || 'gemini-2.5-flash',
    openrouter: env.IA_OPENROUTER_VISION_MODEL || 'openrouter/free',
    groq: env.IA_GROQ_VISION_MODEL || 'meta-llama/llama-4-scout-17b-16e-instruct',
  };
  return ['gemini', 'openrouter', 'groq']
    .map((id) => base.find((p) => p.id === id))
    .filter((p) => p && p.configurado)
    .map((p) => ({ ...p, modeloVisao: modelos[p.id] }));
}
async function iaChamarVisao(p, mime, base64, env) {
  const segredos = [env.GEMINI_API_KEY, env.GROQ_API_KEY,
    env.CLOUDFLARE_WORKERS_AI_TOKEN, env.CLOUDFLARE_API_TOKEN,
    env.OPENROUTER_API_KEY].filter(Boolean);
  let r;
  if (p.id === 'gemini') {
    r = await iaFetchServidor(
      'https://generativelanguage.googleapis.com/v1beta/models/' +
        encodeURIComponent(p.modeloVisao) + ':generateContent',
      { method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-goog-api-key': p.chave },
        body: JSON.stringify({ contents: [{ role: 'user', parts: [
          { text: IA_OCR_PROMPT },
          { inlineData: { mimeType: mime, data: base64 } }] }],
          generationConfig: { temperature: 0, maxOutputTokens: 1200 } }) }, 90000);
  } else {
    const url = p.id === 'groq'
      ? 'https://api.groq.com/openai/v1/chat/completions'
      : 'https://openrouter.ai/api/v1/chat/completions';
    const headers = { 'Content-Type': 'application/json',
      Authorization: 'Bearer ' + p.chave };
    if (p.id === 'openrouter') {
      headers['HTTP-Referer'] = env.IA_HTTP_REFERER ||
        'https://kayrons-library.richard-kayron15.workers.dev';
      headers['X-Title'] = "Kayron's Library";
    }
    r = await iaFetchServidor(url, { method: 'POST', headers,
      body: JSON.stringify({ model: p.modeloVisao, temperature: 0, max_tokens: 1200,
        messages: [{ role: 'user', content: [
          { type: 'text', text: IA_OCR_PROMPT },
          { type: 'image_url', image_url: { url: 'data:' + mime + ';base64,' + base64 } }] }] }) }, 90000);
  }
  if (!r.ok) throw new Error(iaErroProvedor(r.status, r.dados, segredos));
  const texto = iaTextoResposta(p.id, r.dados);
  if (!texto || /^\[sem texto legível\]$/i.test(texto))
    throw new Error('sem texto legível na página');
  return texto;
}
async function rotaIaOcr(request, env, url) {
  if (url.pathname !== '/ia-ocr' || request.method !== 'POST') return null;
  const user = await usuarioLogado(request, env);
  if (!user) return json(request, env, { erro: 'login inválido ou expirado' }, 401);
  let corpo; try { corpo = await request.json(); } catch {
    return json(request, env, { erro: 'JSON inválido' }, 400); }
  const mime = String(corpo.mime || '');
  const imagem = String(corpo.imagem || '');
  if (!['image/jpeg', 'image/png', 'image/webp'].includes(mime))
    return json(request, env, { erro: 'formato de imagem não aceito pro OCR' }, 400);
  if (!imagem || imagem.length > 3500000 || !/^[A-Za-z0-9+/=]+$/.test(imagem))
    return json(request, env, { erro: 'imagem vazia ou grande demais pro OCR (reduz a página)' }, 400);
  const prontos = iaProvedoresVisao(env);
  if (!prontos.length) return json(request, env, {
    erro: 'OCR do servidor ainda não configurado (nenhum secret de provedor com visão no Worker).',
    ...iaStatusPublico(env) }, 503);
  const falhas = [];
  for (const p of prontos) {
    try {
      const texto = await iaChamarVisao(p, mime, imagem, env);
      return json(request, env, { texto, provedor: p.nome, provedorId: p.id,
        modelo: p.modeloVisao, pagina: corpo.pagina || null, falhas });
    } catch (e) {
      falhas.push(p.nome + ': ' + String((e && e.message) || e));
    }
  }
  return json(request, env, {
    erro: 'OCR falhou em todos os provedores com visão — ' + falhas.join(' · '),
    falhas }, 502);
}

// 1.11.0 IA na nuvem: Cloudflare Workers AI nao libera CORS pro
// navegador, entao passa por aqui. A chave/token do Rick vem no
// corpo, so de passagem: nunca gravada nem logada. Gemini/Groq/
// OpenRouter o app chama direto (CORS liberado).
async function rotaIaProxy(request, env, url) {
  if (url.pathname !== '/ia-proxy' || request.method !== 'POST') return null;
  const user = await usuarioLogado(request, env);
  if (!user) return json(request, env, { erro: 'login inválido ou expirado' }, 401);
  let corpo; try { corpo = await request.json(); } catch {
    return json(request, env, { erro: 'JSON inválido' }, 400); }
  if (corpo.provedor !== 'cloudflare')
    return json(request, env, { erro: 'provedor inválido' }, 400);
  const conta = String(corpo.conta || ''), chave = String(corpo.chave || '');
  const modelo = String(corpo.modelo || '');
  if (!/^[a-f0-9]{32}$/i.test(conta) || !chave)
    return json(request, env, { erro: 'Cloudflare: confira o Account ID e o token em Ajustes > IA' }, 400);
  if (!modelo.startsWith('@cf/'))
    return json(request, env, { erro: 'modelo Cloudflare inválido' }, 400);
  const system = String(corpo.system || '').slice(0, 4000);
  const userMsg = String(corpo.user || '').slice(0, 60000);
  if (!userMsg) return json(request, env, { erro: 'pergunta vazia' }, 400);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 60000);
  let resp;
  try {
    resp = await fetch(
      `https://api.cloudflare.com/client/v4/accounts/${conta}/ai/run/${modelo}`,
      { method: 'POST', signal: ctrl.signal,
        headers: { 'Content-Type': 'application/json',
          Authorization: 'Bearer ' + chave },
        body: JSON.stringify({ max_tokens: limiteTokens, temperature: 0.2,
          messages: [{ role: 'system', content: system },
                     { role: 'user', content: userMsg }] }) });
  } catch {
    return json(request, env, { erro: 'Cloudflare Workers AI não respondeu (tempo esgotado)' }, 502);
  } finally { clearTimeout(timer); }
  const dados = await resp.json().catch(() => ({}));
  if (!resp.ok || dados.success === false) {
    const detalhe = (dados.errors && dados.errors[0] && dados.errors[0].message) || '';
    const msg = resp.status === 429
      ? 'quota/limite do grátis atingido (429)'
      : (resp.status === 401 || resp.status === 403)
        ? 'token recusado (' + resp.status + ') — confira o token Workers AI'
        : 'Cloudflare respondeu ' + resp.status;
    return json(request, env, { erro: msg + (detalhe ? ': ' + detalhe : '') }, 502);
  }
  const texto = String((dados.result && dados.result.response) || '').trim();
  if (!texto) return json(request, env, { erro: 'Cloudflare devolveu resposta vazia' }, 502);
  return json(request, env, { texto, provedor: 'cloudflare', modelo });
}

// 1.11.0 busca web [web] na web (no APK o nativo busca direto):
// DuckDuckGo HTML nao libera CORS, entao o Worker busca e devolve.
async function rotaIaBusca(request, env, url) {
  if (url.pathname !== '/ia-busca' || request.method !== 'POST') return null;
  const user = await usuarioLogado(request, env);
  if (!user) return json(request, env, { erro: 'login inválido ou expirado' }, 401);
  let corpo; try { corpo = await request.json(); } catch {
    return json(request, env, { erro: 'JSON inválido' }, 400); }
  const q = String(corpo.q || '').slice(0, 300).trim();
  if (!q) return json(request, env, { erro: 'busca vazia' }, 400);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 20000);
  try {
    const resp = await fetch(
      'https://html.duckduckgo.com/html/?q=' + encodeURIComponent(q),
      { signal: ctrl.signal, headers: {
        'User-Agent': 'Mozilla/5.0 KayronsLibrary/1.11' } });
    if (!resp.ok) return json(request, env, { erro: 'busca respondeu ' + resp.status }, 502);
    const html = (await resp.text()).slice(0, 400000);
    return json(request, env, { html });
  } catch {
    return json(request, env, { erro: 'busca web não respondeu' }, 502);
  } finally { clearTimeout(timer); }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }
    if (url.pathname === '/health' && request.method === 'GET') {
      return json(request, env, { ok: true, servico: "Kayron's Library R2", kindle: true, kindle_plugin: true, meta_proxy: true, ia_proxy: true, ia_servidor: true, ia_ocr: true });
    }
    const kindle = await rotaKindle(request, env, url);
    if (kindle) return kindle;
    const meta = await rotaMetaProxy(request, env, url);
    if (meta) return meta;
    const iaStatus = await rotaIaStatus(request, env, url);
    if (iaStatus) return iaStatus;
    const iaPerguntar = await rotaIaPerguntar(request, env, url);
    if (iaPerguntar) return iaPerguntar;
    const iaOcr = await rotaIaOcr(request, env, url);
    if (iaOcr) return iaOcr;
    const ia = await rotaIaProxy(request, env, url);
    if (ia) return ia;
    const iaBusca = await rotaIaBusca(request, env, url);
    if (iaBusca) return iaBusca;
    if (request.method !== 'POST' ||
        !['/upload-url', '/download-url'].includes(url.pathname)) {
      return json(request, env, { erro: 'rota não encontrada' }, 404);
    }

    const user = await usuarioLogado(request, env);
    if (!user) {
      return json(request, env, { erro: 'login inválido ou expirado' }, 401);
    }
    const pastaDoUsuario = `users/${user.id}/`;

    let corpo;
    try { corpo = await request.json(); } catch {
      return json(request, env, { erro: 'JSON inválido' }, 400);
    }

    if (url.pathname === '/upload-url') {
      const { bookId, kind, ext } = corpo || {};
      const extensao = String(ext || '').toLowerCase().replace(/^\./, '');
      const permitidas = kind === 'cover' ? EXTENSOES_CAPA : EXTENSOES_LIVRO;
      if (!UUID_RE.test(bookId || '')) {
        return json(request, env, { erro: 'bookId inválido' }, 400);
      }
      if (!['book', 'cover'].includes(kind) || !permitidas.includes(extensao)) {
        return json(request, env, { erro: 'tipo/extensão não permitido' }, 400);
      }
      const nome = kind === 'cover' ? `cover.${extensao}` : `book.${extensao}`;
      const key = `${pastaDoUsuario}${bookId}/${nome}`;
      return json(request, env, {
        url: await urlAssinada(env, 'PUT', key),
        key,
        expiresIn: EXPIRA_SEGUNDOS,
      });
    }

    // /download-url: só assina se o arquivo for da pasta do usuário.
    const key = String((corpo && corpo.key) || '');
    if (!key.startsWith(pastaDoUsuario) || key.includes('..')) {
      return json(request, env, { erro: 'arquivo não pertence ao usuário' }, 403);
    }
    return json(request, env, {
      url: await urlAssinada(env, 'GET', key),
      expiresIn: EXPIRA_SEGUNDOS,
    });
  },
};
