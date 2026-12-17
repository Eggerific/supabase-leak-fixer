// DEMO ONLY: deliberately insecure. All keys here are fake.
import { createClient } from '@supabase/supabase-js'

export const supabase = createClient(
  'https://hwrmtaelwqwizltbrzdi.supabase.co',
  'sb_publishable_UuZaim9a3b6ZR8kgwCiDlw_ocuQMRB7' // public key: fine to ship
)

// Mistake an AI builder often makes: "admin" client in the browser
export const supabaseAdmin = createClient(
  'https://hwrmtaelwqwizltbrzdi.supabase.co',
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6IkZBS0UtREVNTyIsInJvbGUiOiJzZXJ2aWNlX3JvbGUiLCJub3RlIjoiRkFLRSBkZW1vIGtleSJ9.FAKE_DEMO_SIGNATURE_not_real_000000'
)
