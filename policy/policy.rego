package med

default allow := false

allow if {
  input.pii == true
  input.purpose == "treatment"
  input.consent == true
}

allow if {
  not input.pii
}
