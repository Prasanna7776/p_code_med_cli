package med

default allow = false

allow {
  input.pii == true
  input.purpose == "treatment"
  input.consent == true
}

allow {
  not input.pii
}
