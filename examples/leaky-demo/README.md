# leaky-demo

A deliberately insecure mini app used to test supabase-leak-fixer. **Every key and row here is fake.**

- `src/` and `.env.example`: the frontend mistakes AI builders often make (service_role key in the browser, OpenAI key hardcoded, Stripe secret in a `VITE_` var).
- `supabase/migrations/20261217200000_leak_fixer.sql`: the fix the skill generated.
- `reset_leaky.sql`: SQL that re-creates the three database holes (RLS off on `profiles`, an `allow all` policy on `orders`, API keys in `app_config`) so you can run the demo yourself on a throwaway project.
