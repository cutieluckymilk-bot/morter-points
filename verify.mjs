import {readFileSync} from 'node:fs'
const html=readFileSync('public/index.html','utf8')
if(/location\.replace|https?:\/\/[^/]+\.site\//i.test(html))throw Error("Unexpected navigation")
for(const [,code] of html.matchAll(/<script>([\s\S]*?)<\/script>/g))new Function(code)
