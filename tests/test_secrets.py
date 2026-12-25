"""Synthetic examples of token formats recognized by redaction."""

import unittest
from mnemogate import detectors


class Redact(unittest.TestCase):
    def test_anthropic_key_redacted(self):
        prefix = "sk-" + "ant-" + "api03"
        text = "Key " + prefix + "-" + "A" * 42 + " in the note\n"
        out, flags = detectors.redact_secrets(text)
        self.assertEqual(flags, ["secret-redacted"])
        self.assertIn("<redacted:anthropic>", out)
        self.assertNotIn(prefix, out)

    def test_github_pat_redacted(self):
        out, flags = detectors.redact_secrets("ghp_" + "A" * 36 + "\n")
        self.assertEqual(flags, ["secret-redacted"])
        self.assertIn("<redacted:github>", out)

    def test_aws_key_redacted(self):
        out, flags = detectors.redact_secrets("AK" + "IA" + "Z" * 16 + "\n")
        self.assertIn("<redacted:aws>", out)
        self.assertEqual(flags, ["secret-redacted"])

    def test_notion_token_redacted(self):
        out, flags = detectors.redact_secrets("ntn_" + "b" * 40 + "\n")
        self.assertIn("<redacted:notion>", out)
        self.assertEqual(flags, ["secret-redacted"])

    def test_clean_text_untouched(self):
        text = "The blue deck goes under the divider.\n"
        out, flags = detectors.redact_secrets(text)
        self.assertEqual(out, text)
        self.assertEqual(flags, [])

    def test_redaction_is_idempotent(self):
        once, _ = detectors.redact_secrets("ghp_" + "C" * 36 + "\n")
        twice, flags = detectors.redact_secrets(once)
        self.assertEqual(once, twice)
        self.assertEqual(flags, [])

    def test_vercel_ai_gateway_key_redacted(self):
        out, flags = detectors.redact_secrets("vck_" + "x" * 40 + "\n")
        self.assertEqual(flags, ["secret-redacted"])
        self.assertIn("<redacted:vercel-ai-gateway>", out)

    def test_neo4j_aura_uri_redacted(self):
        out, flags = detectors.redact_secrets("neo4j+s" + "://user:pass" + "word" * 5 + "@graph.example\n")
        self.assertEqual(flags, ["secret-redacted"])
        self.assertIn("<redacted:neo4j-aura-uri>", out)

    def test_firecrawl_key_redacted(self):
        out, flags = detectors.redact_secrets("fc-" + "A" * 30 + "\n")
        self.assertEqual(flags, ["secret-redacted"])
        self.assertIn("<redacted:firecrawl>", out)

    def test_bearer_token_redacted(self):
        out, flags = detectors.redact_secrets("Bearer " + "x" * 30 + "\n")
        self.assertEqual(flags, ["secret-redacted"])
        self.assertIn("<redacted:bearer>", out)

    def test_vercel_token_env_assignment_redacted(self):
        text = "VERCEL_TOKEN=" + "p" * 30 + "\n"
        out, flags = detectors.redact_secrets(text)
        self.assertEqual(flags, ["secret-redacted"])
        self.assertIn("VERCEL_TOKEN=<redacted:vercel>", out)
        # Verify the key is preserved
        self.assertIn("VERCEL_TOKEN=", out)
        # Verify the value was replaced
        self.assertNotIn("p" * 30, out)

    def test_neo4j_password_env_assignment_redacted(self):
        text = "NEO4J_PASSWORD=" + "q" * 25 + "\n"
        out, flags = detectors.redact_secrets(text)
        self.assertEqual(flags, ["secret-redacted"])
        self.assertIn("NEO4J_PASSWORD=<redacted:neo4j-aura>", out)
        # Verify the key is preserved
        self.assertIn("NEO4J_PASSWORD=", out)
        # Verify the value was replaced
        self.assertNotIn("q" * 25, out)

    def test_vercel_token_env_assignment_with_spaces_redacted(self):
        text = "VERCEL_TOKEN = " + "r" * 30 + "\n"
        out, flags = detectors.redact_secrets(text)
        self.assertEqual(flags, ["secret-redacted"])
        self.assertIn("VERCEL_TOKEN = <redacted:vercel>", out)

    def test_neo4j_password_env_assignment_idempotent(self):
        once, _ = detectors.redact_secrets("NEO4J_PASSWORD=" + "s" * 25 + "\n")
        twice, flags = detectors.redact_secrets(once)
        self.assertEqual(once, twice)
        self.assertEqual(flags, [])

    def test_vercel_token_env_assignment_idempotent(self):
        once, _ = detectors.redact_secrets("VERCEL_TOKEN=" + "t" * 30 + "\n")
        twice, flags = detectors.redact_secrets(once)
        self.assertEqual(once, twice)
        self.assertEqual(flags, [])

    def test_openai_project_key_redacted(self):
        out, flags = detectors.redact_secrets("key sk-" + "proj-" + "A1b2" * 12 + " in the note\n")
        self.assertEqual(flags, ["secret-redacted"])
        self.assertIn("<redacted:openai>", out)
        self.assertNotIn("A1b2A1b2", out)

    def test_stripe_secret_key_redacted(self):
        out, flags = detectors.redact_secrets("sk_" + "live_" + "c" * 28 + "\n")
        self.assertEqual(flags, ["secret-redacted"])
        self.assertIn("<redacted:stripe>", out)

    def test_stripe_publishable_live_key_redacted(self):
        out, flags = detectors.redact_secrets("pk_" + "live_" + "d" * 28 + "\n")
        self.assertEqual(flags, ["secret-redacted"])
        self.assertIn("<redacted:stripe>", out)

    def test_slack_bot_token_redacted(self):
        out, flags = detectors.redact_secrets("xox" + "b-" + f"{1:010d}-{2:010d}-" + "e" * 24 + "\n")
        self.assertEqual(flags, ["secret-redacted"])
        self.assertIn("<redacted:slack>", out)

    def test_gitlab_pat_redacted(self):
        out, flags = detectors.redact_secrets("glpat" + "-" + "f" * 20 + "\n")
        self.assertEqual(flags, ["secret-redacted"])
        self.assertIn("<redacted:gitlab>", out)

    def test_words_that_only_look_like_prefixes_untouched(self):
        text = "Names in the game settings: sk_live_view, pk_live, glpat-short, and sk-project\n"
        out, flags = detectors.redact_secrets(text)
        self.assertEqual(out, text)
        self.assertEqual(flags, [])
