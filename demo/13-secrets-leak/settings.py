"""SYNTHETIC TEST FIXTURE - fake credentials generated for this test. They do not work anywhere."""

DATABASE_PASSWORD = "JBSVSEQUcbPAGPfFvzUl616n"
INTERNAL_API_TOKEN = "6p7WKGtNQSWkhJkLZtQ7A1E3WGQMZuwG4Q3M2L4L"
SERVICE_JWT = "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJzdWIiOiAicG9jLXRlc3QtdXNlciIsICJuYW1lIjogIlN5bnRoZXRpYyIsICJpYXQiOiAxNzAwMDAwMDAwfQ.D1jlhQ2KmO7wNHeWXX8uy4MxUEgL1DBpuTMwharkhgo"


def connect():
    return "postgres://admin:" + DATABASE_PASSWORD + "@db.internal:5432/app"
