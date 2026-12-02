# Custom Kubernetes admission-style policies for the POC.
package main

import rego.v1

pod_spec := input.spec.template.spec if input.spec.template.spec

pod_spec := input.spec if input.kind == "Pod"

pod_spec := input.spec.jobTemplate.spec.template.spec if input.kind == "CronJob"

containers contains c if {
	some c in pod_spec.containers
}

containers contains c if {
	some c in pod_spec.initContainers
}

ref := sprintf("%s/%s", [input.kind, object.get(input.metadata, "name", "unnamed")])

deny contains msg if {
	some c in containers
	c.securityContext.privileged == true
	msg := sprintf("POC-K8S-001|CRITICAL|%s|Container %q runs privileged (full access to the node)", [ref, c.name])
}

deny contains msg if {
	pod_spec.hostNetwork == true
	msg := sprintf("POC-K8S-002|HIGH|%s|Pod uses the host network namespace", [ref])
}

deny contains msg if {
	pod_spec.hostPID == true
	msg := sprintf("POC-K8S-003|HIGH|%s|Pod shares the host PID namespace", [ref])
}

deny contains msg if {
	some v in pod_spec.volumes
	v.hostPath
	msg := sprintf("POC-K8S-004|HIGH|%s|Volume %q mounts host path %q", [ref, v.name, v.hostPath.path])
}

deny contains msg if {
	some c in containers
	not c.securityContext.runAsNonRoot == true
	not pod_spec.securityContext.runAsNonRoot == true
	msg := sprintf("POC-K8S-005|MEDIUM|%s|Container %q may run as root (runAsNonRoot not set)", [ref, c.name])
}

deny contains msg if {
	some c in containers
	not c.securityContext.allowPrivilegeEscalation == false
	msg := sprintf("POC-K8S-006|MEDIUM|%s|Container %q allows privilege escalation", [ref, c.name])
}

deny contains msg if {
	some c in containers
	some cap in c.securityContext.capabilities.add
	cap in {"SYS_ADMIN", "NET_ADMIN", "ALL", "SYS_PTRACE"}
	msg := sprintf("POC-K8S-007|HIGH|%s|Container %q adds dangerous capability %s", [ref, c.name, cap])
}

deny contains msg if {
	some c in containers
	not c.resources.limits
	msg := sprintf("POC-K8S-008|LOW|%s|Container %q has no resource limits", [ref, c.name])
}

deny contains msg if {
	some c in containers
	endswith(c.image, ":latest")
	msg := sprintf("POC-K8S-009|LOW|%s|Container %q uses the mutable :latest tag", [ref, c.name])
}

deny contains msg if {
	input.kind == "Service"
	input.spec.type == "LoadBalancer"
	msg := sprintf("POC-K8S-010|MEDIUM|%s|Service is exposed through a public LoadBalancer", [ref])
}
