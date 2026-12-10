# Image URL to use all building/pushing image targets
IMG ?= controller:latest
# YEAR defines the year value used for substituting the YEAR placeholder in the boilerplate header.
YEAR ?= $(shell date +%Y)

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

# CONTAINER_TOOL defines the container tool to be used for building images.
# Be aware that the target commands are only tested with Docker which is
# scaffolded by default. However, you might want to replace it to use other
# tools. (i.e. podman)
CONTAINER_TOOL ?= docker

# Setting SHELL to bash allows bash commands to be executed by recipes.
# Options are set to exit when a recipe line exits non-zero or a piped command fails.
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: build

##@ General

# The help target prints out all targets with their descriptions organized
# beneath their categories. The categories are represented by '##@' and the
# target descriptions by '##'. The awk command is responsible for reading the
# entire set of makefiles included in this invocation, looking for lines of the
# file as xyz: ## something, and then pretty-format the target and help. Then,
# if there's a line with ##@ something, that gets pretty-printed as a category.
# More info on the usage of ANSI control characters for terminal formatting:
# https://en.wikipedia.org/wiki/ANSI_escape_code#SGR_parameters
# More info on the awk command:
# http://linuxcommand.org/lc3_adv_awk.php

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

# PROTOC_INCLUDE is the include path for well-known proto types (google/protobuf).
PROTOC_INCLUDE ?= $(shell brew --prefix protobuf 2>/dev/null)/include

.PHONY: proto
proto: ## Regenerate Go stubs from proto/waf/v1/config.proto using protoc.
	@command -v protoc >/dev/null 2>&1 || { echo "protoc not found. Install via: brew install protobuf"; exit 1; }
	@command -v protoc-gen-go >/dev/null 2>&1 || go install google.golang.org/protobuf/cmd/protoc-gen-go@latest
	@command -v protoc-gen-go-grpc >/dev/null 2>&1 || go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest
	protoc \
		--go_out=proto/waf/v1 \
		--go_opt=paths=source_relative \
		--go-grpc_out=proto/waf/v1 \
		--go-grpc_opt=paths=source_relative \
		-I proto/waf/v1 \
		-I $(PROTOC_INCLUDE) \
		proto/waf/v1/config.proto

.PHONY: manifests
manifests: controller-gen ## Generate WebhookConfiguration, ClusterRole and CustomResourceDefinition objects.
	"$(CONTROLLER_GEN)" rbac:roleName=manager-role crd webhook paths="./..." output:crd:artifacts:config=config/crd/bases

.PHONY: generate
generate: controller-gen ## Generate code containing DeepCopy, DeepCopyInto, and DeepCopyObject method implementations.
	"$(CONTROLLER_GEN)" object:headerFile="hack/boilerplate.go.txt",year=$(YEAR) paths="./..."

.PHONY: fmt
fmt: ## Run go fmt against code.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

.PHONY: test
test: manifests generate fmt vet setup-envtest ## Run tests.
	KUBEBUILDER_ASSETS="$(shell "$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path)" go test $$(go list ./... | grep -v /e2e) -coverprofile cover.out

# TODO(user): To use a different vendor for e2e tests, modify the setup under 'tests/e2e'.
# The default setup assumes Kind is pre-installed and builds/loads the Manager Docker image locally.
# kubectl kuberc is disabled by default for test isolation; enable with:
# - KUBECTL_KUBERC=true
# CertManager is installed by default; skip with:
# - CERT_MANAGER_INSTALL_SKIP=true
KIND_CLUSTER ?= coraza-operator-test-e2e

.PHONY: setup-test-e2e
setup-test-e2e: ## Set up a Kind cluster for e2e tests if it does not exist
	@command -v $(KIND) >/dev/null 2>&1 || { \
		echo "Kind is not installed. Please install Kind manually."; \
		exit 1; \
	}
	@case "$$($(KIND) get clusters)" in \
		*"$(KIND_CLUSTER)"*) \
			echo "Kind cluster '$(KIND_CLUSTER)' already exists. Skipping creation." ;; \
		*) \
			echo "Creating Kind cluster '$(KIND_CLUSTER)'..."; \
			$(KIND) create cluster --name $(KIND_CLUSTER) ;; \
	esac

.PHONY: test-e2e
test-e2e: setup-test-e2e manifests generate fmt vet ## Run the e2e tests. Expected an isolated environment using Kind.
	KIND=$(KIND) KIND_CLUSTER=$(KIND_CLUSTER) go test -tags=e2e ./test/e2e/ -v -ginkgo.v
	$(MAKE) cleanup-test-e2e

.PHONY: cleanup-test-e2e
cleanup-test-e2e: ## Tear down the Kind cluster used for e2e tests
	@$(KIND) delete cluster --name $(KIND_CLUSTER)

.PHONY: lint
lint: golangci-lint ## Run golangci-lint linter
	"$(GOLANGCI_LINT)" run

.PHONY: lint-fix
lint-fix: golangci-lint ## Run golangci-lint linter and perform fixes
	"$(GOLANGCI_LINT)" run --fix

.PHONY: lint-config
lint-config: golangci-lint ## Verify golangci-lint linter configuration
	"$(GOLANGCI_LINT)" config verify

##@ Coverage

COVERAGE_DIR ?= coverage

.PHONY: test-coverage
test-coverage: manifests generate setup-envtest ## Run all non-e2e tests with coverage into $(COVERAGE_DIR)/.
	@mkdir -p "$(COVERAGE_DIR)"
	KUBEBUILDER_ASSETS="$(shell "$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path)" \
		go test $$(go list ./... | grep -v /e2e) -covermode=atomic -coverprofile="$(COVERAGE_DIR)/coverage.out"
	go tool cover -func="$(COVERAGE_DIR)/coverage.out" > "$(COVERAGE_DIR)/coverage.txt"
	go tool cover -html="$(COVERAGE_DIR)/coverage.out" -o "$(COVERAGE_DIR)/coverage.html"
	@grep "total:" "$(COVERAGE_DIR)/coverage.txt"

.PHONY: coverage-json
coverage-json: ## Generate the shields.io coverage badge JSON from $(COVERAGE_DIR)/coverage.txt.
	@mkdir -p .github/badges
	@COVERAGE=$$(grep "total:" "$(COVERAGE_DIR)/coverage.txt" | awk '{print $$3}' | sed 's/%//'); \
	COLOR=$$(awk -v c="$$COVERAGE" 'BEGIN { if (c >= 90) print "brightgreen"; else if (c >= 80) print "green"; else if (c >= 70) print "yellow"; else if (c >= 60) print "orange"; else print "red" }'); \
	printf '{\n  "schemaVersion": 1,\n  "label": "coverage",\n  "message": "%s%%",\n  "color": "%s"\n}\n' "$$COVERAGE" "$$COLOR" > .github/badges/coverage.json
	@cat .github/badges/coverage.json

##@ Security

# -exclude-generated skips proto/waf/v1/*.pb.go (generated unsafe pointer use).
# -exclude-dir=test skips the e2e scaffolding in test/utils, which shells out to
# kubectl/make by design; it is never built into a shipped binary.
# -nosec-require-rules forces every #nosec annotation to name the rule it waives,
# so a blanket "#nosec" cannot silently disable the whole scanner for a line.
.PHONY: gosec
gosec: gosec-bin ## Run the gosec security scanner.
	GOFLAGS="-buildvcs=false -p=$(GOSEC_CONCURRENCY)" GOMEMLIMIT=$(GOSEC_MEMLIMIT) \
		"$(GOSEC)" -concurrency=$(GOSEC_CONCURRENCY) \
			-exclude-generated -exclude-dir=test -nosec-require-rules ./...

.PHONY: vuln
vuln: govulncheck ## Check dependencies and stdlib for known vulnerabilities.
	GOFLAGS="-buildvcs=false" "$(GOVULNCHECK)" ./...

##@ Quality

.PHONY: cyclo
cyclo: gocyclo ## Fail if any function exceeds the cyclomatic complexity threshold.
	@out="$$("$(GOCYCLO)" -over $(CYCLO_THRESHOLD) -ignore '$(CYCLO_IGNORE)' .)"; \
	if [ -n "$$out" ]; then \
		echo "Functions above complexity threshold $(CYCLO_THRESHOLD):"; \
		echo "$$out"; \
		exit 1; \
	fi; \
	echo "All functions are below complexity threshold $(CYCLO_THRESHOLD)"

.PHONY: cyclo-report
cyclo-report: gocyclo ## Show the 20 most complex functions.
	@"$(GOCYCLO)" -top 20 -ignore '$(CYCLO_IGNORE)' .

##@ Release

.PHONY: test-release-tooling
test-release-tooling: ## Verify the semantic-release dependency set renders release notes (needs node+npm, no cluster).
	@echo "Checking the semantic-release dependency set renders release notes..."
	npm ci --no-audit --no-fund
	node hack/verify-release-tooling.mjs

##@ Code Generation

HELM_CHART_DIR ?= charts/coraza-operator
HELM_CRD_DIR = $(HELM_CHART_DIR)/templates/crds

# Single source of truth for CRDs is config/crd/bases/. The chart copies are
# generated, never hand-edited: a stale chart CRD would ship an API contract
# that no longer matches api/v1/ to end-user clusters. The chart-level labels
# are re-injected here so the generated copy keeps them without manual edits.
.PHONY: sync-helm-crd
sync-helm-crd: ## Sync generated CRDs from config/crd/bases/ into the Helm chart.
	@mkdir -p "$(HELM_CRD_DIR)"
	@for crd in config/crd/bases/*.yaml; do \
		[ -f "$$crd" ] || continue; \
		target="$(HELM_CRD_DIR)/$$(basename "$$crd" .yaml | sed 's/.*_//').yaml"; \
		{ echo '{{- if .Values.installCRDs }}'; \
		  awk '!done && /^  name: / { print; print "  labels:"; print "    {{- include \"coraza-operator.labels\" . | nindent 4 }}"; done = 1; next } { print }' "$$crd"; \
		  echo '{{- end }}'; } > "$$target"; \
		echo "synced $$crd -> $$target"; \
	done

.PHONY: generate-all
generate-all: manifests generate sync-helm-crd ## Regenerate CRDs, DeepCopy code and sync the Helm chart. Run after any api/v1/ change.

##@ Build

.PHONY: build
build: manifests generate fmt vet ## Build manager binary.
	go build -o bin/manager cmd/main.go

.PHONY: run
run: manifests generate fmt vet ## Run a controller from your host.
	go run ./cmd/main.go

# If you wish to build the manager image targeting other platforms you can use the --platform flag.
# (i.e. docker build --platform linux/arm64). However, you must enable docker buildKit for it.
# More info: https://docs.docker.com/develop/develop-images/build_enhancements/
.PHONY: docker-build
docker-build: ## Build docker image with the manager.
	$(CONTAINER_TOOL) build -t ${IMG} .

.PHONY: docker-push
docker-push: ## Push docker image with the manager.
	$(CONTAINER_TOOL) push ${IMG}

# PLATFORMS defines the target platforms for the manager image be built to provide support to multiple
# architectures. (i.e. make docker-buildx IMG=myregistry/mypoperator:0.0.1). To use this option you need to:
# - be able to use docker buildx. More info: https://docs.docker.com/build/buildx/
# - have enabled BuildKit. More info: https://docs.docker.com/develop/develop-images/build_enhancements/
# - be able to push the image to your registry (i.e. if you do not set a valid value via IMG=<myregistry/image:<tag>> then the export will fail)
# To adequately provide solutions that are compatible with multiple platforms, you should consider using this option.
PLATFORMS ?= linux/arm64,linux/amd64,linux/s390x,linux/ppc64le
.PHONY: docker-buildx
docker-buildx: ## Build and push docker image for the manager for cross-platform support
	# copy existing Dockerfile and insert --platform=${BUILDPLATFORM} into Dockerfile.cross, and preserve the original Dockerfile
	sed -e '1 s/\(^FROM\)/FROM --platform=\$$\{BUILDPLATFORM\}/; t' -e ' 1,// s//FROM --platform=\$$\{BUILDPLATFORM\}/' Dockerfile > Dockerfile.cross
	- $(CONTAINER_TOOL) buildx create --name coraza-operator-builder
	$(CONTAINER_TOOL) buildx use coraza-operator-builder
	- $(CONTAINER_TOOL) buildx build --push --platform=$(PLATFORMS) --tag ${IMG} -f Dockerfile.cross .
	- $(CONTAINER_TOOL) buildx rm coraza-operator-builder
	rm Dockerfile.cross

.PHONY: build-installer
build-installer: manifests generate kustomize ## Generate a consolidated YAML with CRDs and deployment.
	mkdir -p dist
	cd config/manager && "$(KUSTOMIZE)" edit set image controller=${IMG}
	"$(KUSTOMIZE)" build config/default > dist/install.yaml

##@ Deployment

ifndef ignore-not-found
  ignore-not-found = false
endif

.PHONY: install
install: manifests kustomize ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	@out="$$( "$(KUSTOMIZE)" build config/crd 2>/dev/null || true )"; \
	if [ -n "$$out" ]; then echo "$$out" | "$(KUBECTL)" apply -f -; else echo "No CRDs to install; skipping."; fi

.PHONY: uninstall
uninstall: manifests kustomize ## Uninstall CRDs from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	@out="$$( "$(KUSTOMIZE)" build config/crd 2>/dev/null || true )"; \
	if [ -n "$$out" ]; then echo "$$out" | "$(KUBECTL)" delete --ignore-not-found=$(ignore-not-found) -f -; else echo "No CRDs to delete; skipping."; fi

.PHONY: deploy
deploy: manifests kustomize ## Deploy controller to the K8s cluster specified in ~/.kube/config.
	cd config/manager && "$(KUSTOMIZE)" edit set image controller=${IMG}
	"$(KUSTOMIZE)" build config/default | "$(KUBECTL)" apply -f -

.PHONY: undeploy
undeploy: kustomize ## Undeploy controller from the K8s cluster specified in ~/.kube/config. Call with ignore-not-found=true to ignore resource not found errors during deletion.
	"$(KUSTOMIZE)" build config/default | "$(KUBECTL)" delete --ignore-not-found=$(ignore-not-found) -f -

##@ Dependencies

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin
$(LOCALBIN):
	mkdir -p "$(LOCALBIN)"

## Tool Binaries
KUBECTL ?= kubectl
KIND ?= kind
KUSTOMIZE ?= $(LOCALBIN)/kustomize
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen
ENVTEST ?= $(LOCALBIN)/setup-envtest
GOLANGCI_LINT = $(LOCALBIN)/golangci-lint
GOSEC ?= $(LOCALBIN)/gosec
GOVULNCHECK ?= $(LOCALBIN)/govulncheck
GOCYCLO ?= $(LOCALBIN)/gocyclo

# Every tool binary is keyed on its pin and on the Go toolchain that built it:
# analyzers built by an older toolchain cannot read newer export data.
GO_TOOLCHAIN := $(shell go env GOVERSION)

## Tool Versions
# renovate: datasource=go depName=sigs.k8s.io/kustomize/kustomize/v5
KUSTOMIZE_VERSION ?= v5.8.3
# renovate: datasource=go depName=sigs.k8s.io/controller-tools/cmd/controller-gen
CONTROLLER_TOOLS_VERSION ?= v0.23.0

#ENVTEST_VERSION is the version of controller-runtime release branch to fetch the envtest setup script (i.e. release-0.20)
ENVTEST_VERSION ?= $(shell v='$(call gomodver,sigs.k8s.io/controller-runtime)'; \
  [ -n "$$v" ] || { echo "Set ENVTEST_VERSION manually (controller-runtime replace has no tag)" >&2; exit 1; }; \
  printf '%s\n' "$$v" | sed -E 's/^v?([0-9]+)\.([0-9]+).*/release-\1.\2/')

#ENVTEST_K8S_VERSION is the version of Kubernetes to use for setting up ENVTEST binaries (i.e. 1.31)
ENVTEST_K8S_VERSION ?= $(shell v='$(call gomodver,k8s.io/api)'; \
  [ -n "$$v" ] || { echo "Set ENVTEST_K8S_VERSION manually (k8s.io/api replace has no tag)" >&2; exit 1; }; \
  printf '%s\n' "$$v" | sed -E 's/^v?[0-9]+\.([0-9]+).*/1.\1/')

# renovate: datasource=go depName=github.com/golangci/golangci-lint/v2/cmd/golangci-lint
GOLANGCI_LINT_VERSION ?= v2.15.0
# renovate: datasource=go depName=github.com/fzipp/gocyclo/cmd/gocyclo
GOCYCLO_VERSION ?= v0.6.0
# renovate: datasource=go depName=github.com/securego/gosec/v2/cmd/gosec
GOSEC_VERSION ?= v2.30.0
# renovate: datasource=go depName=golang.org/x/vuln/cmd/govulncheck
GOVULNCHECK_VERSION ?= v1.11.0

# gosec is memory hungry on large packages; cap it so it does not evict other
# jobs on shared self-hosted runners.
GOSEC_CONCURRENCY ?= 4
GOSEC_MEMLIMIT ?= 1GiB

# Cyclomatic complexity gate. Generated code and tests are excluded.
CYCLO_THRESHOLD ?= 15
CYCLO_IGNORE ?= _test.go|zz_generated|proto/waf

# Tool rules depend on FORCE so go-install-tool always decides: an existing
# binary built for another pin or toolchain is replaced, not silently reused.
.PHONY: FORCE
FORCE:

.PHONY: kustomize
kustomize: $(KUSTOMIZE) ## Download kustomize locally if necessary.
$(KUSTOMIZE): $(LOCALBIN) FORCE
	$(call go-install-tool,$(KUSTOMIZE),sigs.k8s.io/kustomize/kustomize/v5,$(KUSTOMIZE_VERSION))

.PHONY: controller-gen
controller-gen: $(CONTROLLER_GEN) ## Download controller-gen locally if necessary.
$(CONTROLLER_GEN): $(LOCALBIN) FORCE
	$(call go-install-tool,$(CONTROLLER_GEN),sigs.k8s.io/controller-tools/cmd/controller-gen,$(CONTROLLER_TOOLS_VERSION))

.PHONY: setup-envtest
setup-envtest: envtest ## Download the binaries required for ENVTEST in the local bin directory.
	@echo "Setting up envtest binaries for Kubernetes version $(ENVTEST_K8S_VERSION)..."
	@"$(ENVTEST)" use $(ENVTEST_K8S_VERSION) --bin-dir "$(LOCALBIN)" -p path || { \
		echo "Error: Failed to set up envtest binaries for version $(ENVTEST_K8S_VERSION)."; \
		exit 1; \
	}

.PHONY: envtest
envtest: $(ENVTEST) ## Download setup-envtest locally if necessary.
$(ENVTEST): $(LOCALBIN) FORCE
	$(call go-install-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION))

# The linter is always the custom build with the .custom-gcl.yml plugins.
# GOLANGCI_LINT_VERSION is its only version pin: it is passed to `custom`, so
# .custom-gcl.yml carries no version of its own that could drift.
GOLANGCI_LINT_CUSTOM = $(GOLANGCI_LINT)-custom-$(GOLANGCI_LINT_VERSION)-$(GO_TOOLCHAIN)

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): $(LOCALBIN) FORCE
	@[ -f "$(GOLANGCI_LINT_CUSTOM)" ] || { \
		set -e; \
		echo "Building custom golangci-lint $(GOLANGCI_LINT_VERSION) with plugins..."; \
		go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) custom \
			--version $(GOLANGCI_LINT_VERSION) --destination "$(LOCALBIN)" --name "$$(basename "$(GOLANGCI_LINT_CUSTOM)")"; \
	}; \
	ln -sf "$(GOLANGCI_LINT_CUSTOM)" "$(GOLANGCI_LINT)"

.PHONY: gosec-bin
gosec-bin: $(GOSEC) ## Download gosec locally if necessary.
$(GOSEC): $(LOCALBIN) FORCE
	$(call go-install-tool,$(GOSEC),github.com/securego/gosec/v2/cmd/gosec,$(GOSEC_VERSION))

.PHONY: govulncheck
govulncheck: $(GOVULNCHECK) ## Download govulncheck locally if necessary.
$(GOVULNCHECK): $(LOCALBIN) FORCE
	$(call go-install-tool,$(GOVULNCHECK),golang.org/x/vuln/cmd/govulncheck,$(GOVULNCHECK_VERSION))

.PHONY: gocyclo
gocyclo: $(GOCYCLO) ## Download gocyclo locally if necessary.
$(GOCYCLO): $(LOCALBIN) FORCE
	$(call go-install-tool,$(GOCYCLO),github.com/fzipp/gocyclo/cmd/gocyclo,$(GOCYCLO_VERSION))

# go-install-tool will 'go install' any package with custom target and name of binary,
# unless the binary for this pin and Go toolchain already exists
# $1 - target path with name of binary
# $2 - package url which can be installed
# $3 - specific version of package
define go-install-tool
@[ -f "$(1)-$(3)-$(GO_TOOLCHAIN)" ] && [ "$$(readlink -- "$(1)" 2>/dev/null)" = "$(1)-$(3)-$(GO_TOOLCHAIN)" ] || { \
set -e; \
package=$(2)@$(3) ;\
echo "Downloading $${package}" ;\
rm -f "$(1)" ;\
GOBIN="$(LOCALBIN)" go install $${package} ;\
mv "$(LOCALBIN)/$$(basename "$(1)")" "$(1)-$(3)-$(GO_TOOLCHAIN)" ;\
} ;\
ln -sf "$$(realpath "$(1)-$(3)-$(GO_TOOLCHAIN)")" "$(1)"
endef

define gomodver
$(shell go list -m -f '{{if .Replace}}{{.Replace.Version}}{{else}}{{.Version}}{{end}}' $(1) 2>/dev/null)
endef
