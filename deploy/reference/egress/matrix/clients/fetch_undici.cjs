// Node's undici through the proxy: `node fetch_undici.cjs <url>`.
//
// undici does not read HTTPS_PROXY by itself: the dispatcher is a ProxyAgent built from it here
// (EnvHttpProxyAgent would read HTTPS_PROXY, HTTP_PROXY and NO_PROXY). Node's TLS takes the CA
// from NODE_EXTRA_CA_CERTS. Prints the status and body, then ELAPSED for the request alone.
const { ProxyAgent, fetch } = require("undici");

async function main() {
  const dispatcher = new ProxyAgent({ uri: process.env.HTTPS_PROXY });
  const start = process.hrtime.bigint();
  let ok = false;
  try {
    const res = await fetch(process.argv[2], { dispatcher });
    console.log(res.status, (await res.text()).trim());
    ok = res.status === 200;
  } catch (e) {
    // fetch's TypeError wraps the reason: the whole chain, down to undici's own error.
    const chain = [];
    for (let c = e; c; c = c.cause) chain.push(`${c.name}: ${c.message}`);
    console.log(chain.join(" <- "));
  }
  console.log(`ELAPSED ${(Number(process.hrtime.bigint() - start) / 1e9).toFixed(2)}`);
  process.exit(ok ? 0 : 1);
}

main();
