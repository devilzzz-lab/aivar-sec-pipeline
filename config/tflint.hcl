# Trusted TFLint configuration. Built-in Terraform ruleset only; no plugin downloads.
config {
  call_module_type = "none"
  force            = false
}

plugin "terraform" {
  enabled = true
  preset  = "recommended"
}
