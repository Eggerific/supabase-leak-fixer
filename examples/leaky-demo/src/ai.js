// DEMO ONLY: calling OpenAI straight from the browser with a hardcoded (fake) key
const OPENAI_KEY = 'sk-proj-FAKEDEMOKEY0000000000000000000000000000'
export async function summarize(text) {
  return fetch('https://api.openai.com/v1/responses', { method: 'POST', headers: { Authorization: `Bearer ${OPENAI_KEY}` }, body: JSON.stringify({ input: text }) })
}
