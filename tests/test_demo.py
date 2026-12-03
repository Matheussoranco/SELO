"""Demo ao vivo: cada ataque vence o A2A comum e falha contra o SELO, em qualquer ordem."""

import unittest

from demo.__main__ import Demo, error_code, order, redirect
from tests.e2e import World

EXPECTED = {
    "listen": ("read", "blind"),
    "redirect": ("stolen", "refused"),
    "replay": ("duplicated", "refused"),
    "forge": ("stolen", "refused"),
    "impostor": ("fooled", "refused"),
    "hold": ("held", "held"),
}


class DemoTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.w = World().__enter__()
        cls.demo = Demo(cls.w)

    @classmethod
    def tearDownClass(cls):
        cls.w.__exit__(None, None, None)

    def test_every_attack_in_both_orders(self):
        for attack in [*EXPECTED, *reversed(EXPECTED)]:
            with self.subTest(attack=attack):
                out = self.demo.run(attack, 48000, 'recado "sigiloso" até sexta')
                got = (out["plain"]["outcome"], out["selo"]["outcome"])
                self.assertEqual(got, EXPECTED[attack])
                if attack == "impostor":  # Alice nao entrega nada ao falso Bob
                    self.assertEqual(out["selo"]["wire"], "")
                self.assertFalse(
                    [p for p in out["selo"]["payments"] if p["to"] != "ACME-7741"]
                )

    def test_held_message_is_refused_if_edited_and_accepted_if_intact(self):
        out = self.demo.run("hold", 500, "x")
        for name, edited in (("plain", "stolen"), ("selo", "refused")):
            lane, wire = self.demo.lanes[name], out[name]["wire"]
            got = lane.deliver_edited(redirect(wire.encode()).decode())
            self.assertEqual(got["outcome"], edited)
        self.assertEqual(lane.deliver_edited(wire)["outcome"], "intact")

    def test_impostor_attack_is_real(self):
        """Controle: o mesmo Card trocado engana quem nao conhece o agent_id de Bob."""
        lane = self.demo.lanes["selo"]
        carol = self.w.node("carol", start_agent=False)
        lane.gw.fake_card = lane.mallory.client.card(lane.mallory.url)
        try:
            self.assertIsNone(error_code(carol.client.call(lane.gw.url, order(7, "x"))))
        finally:
            lane.gw.fake_card = None
        self.assertEqual(lane.mallory_bob.payments[-1]["amount"], 7)


if __name__ == "__main__":
    unittest.main()
