/**
 * This repository's GitHub release and security settings. Owner-run
 * (docs/RELEASING.md), never in CI. The stack name and its `github` stage are
 * state keys: never rename them.
 */

import * as Alchemy from "alchemy";
import * as RemovalPolicy from "alchemy/RemovalPolicy";
import { adopt } from "alchemy/AdoptPolicy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as CloudflareState from "@alchemy.run/cloudflare/StateStore";
import * as GitHub from "@alchemy.run/github";
import * as GitHubSettings from "@thomasfosterau/alchemy-github";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";

const owner = "thomasfosterau";
const repository = "rust-wasm-packages";

export default Alchemy.Stack(
  "RustWasmPackagesGitHub",
  {
    // Cloudflare's providers are here only for its state store.
    providers: Layer.mergeAll(
      Cloudflare.providers(),
      GitHub.providers(),
      GitHubSettings.providers(),
    ),
    state: CloudflareState.state(),
    secrets: [Alchemy.Secrets.DotEnv(), Alchemy.Secrets.ProcessEnv()],
  },
  Effect.gen(function* () {
    // No approvals: agents open pull requests as the owner, who can't approve
    // their own. Not strict: requiring an up-to-date branch would turn on the
    // merge-based update. A renamed CI job has to change here too; 15368 is
    // the GitHub Actions app. A live ruleset is adopted by its name.
    yield* GitHub.Ruleset("TrunkRuleset", {
      owner,
      repository,
      name: "Trunk",
      enforcement: "active",
      target: "branch",
      conditions: { include: ["~DEFAULT_BRANCH"] },
      deletion: true,
      nonFastForward: true,
      pullRequest: { requiredApprovingReviewCount: 0, allowedMergeMethods: ["squash"] },
      requiredStatusChecks: {
        checks: [{ context: "ci", integrationId: 15368 }],
        strictRequiredStatusChecksPolicy: false,
      },
    }).pipe(RemovalPolicy.retain(), adopt(true));

    // Once the Release workflow has made a tag, nobody moves or deletes it.
    yield* GitHub.Ruleset("ReleaseTagRuleset", {
      owner,
      repository,
      name: "Release tags",
      enforcement: "active",
      target: "tag",
      conditions: { include: ["refs/tags/@thomasfosterau/*"] },
      deletion: true,
      update: true,
      nonFastForward: true,
    }).pipe(RemovalPolicy.retain(), adopt(true));

    // The publish job holds the npm OIDC token, so the owner approves each
    // run, from `trunk` only. Self-review stays allowed: the owner's own merge
    // of the version pull request starts the run. A deploy overwrites the
    // Environment's whole protection configuration.
    yield* GitHub.Environment("ReleaseEnvironment", {
      owner,
      repository,
      name: "release",
      waitTimer: 0,
      preventSelfReview: false,
      reviewers: { users: [owner] },
      deploymentBranchPolicy: { customBranchPolicies: ["trunk"] },
    }).pipe(RemovalPolicy.retain());

    yield* GitHubSettings.SecuritySettings("SecuritySettings", {
      owner,
      repository,
      vulnerabilityAlerts: true,
      secretScanning: true,
      secretScanningPushProtection: true,
      privateVulnerabilityReporting: true,
      immutableReleases: true,
    });
  }),
);
