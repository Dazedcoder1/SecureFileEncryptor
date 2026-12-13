"""The desktop Rooms page, against the in-memory relay."""

import pytest

pytest.importorskip("PySide6")

from room_relay import FakeRelay  # noqa: E402
from sfe.gui.pages import rooms_page  # noqa: E402
from sfe.rooms.session import State  # noqa: E402
from sfe.storage.settings import SettingsStore  # noqa: E402
from test_rooms import Peer, bytes_out  # noqa: E402


@pytest.fixture
def relay(monkeypatch):
    relay = FakeRelay()
    monkeypatch.setattr(rooms_page, "connector", relay.connect)
    return relay


@pytest.fixture
def page(qtbot, tmp_path, relay):
    settings = SettingsStore(tmp_path / "cfg")
    settings.update(rooms_folder=str(tmp_path / "inbox"))
    page = rooms_page.RoomsPage(settings)
    qtbot.addWidget(page)
    page.show()
    yield page
    page.shutdown()


def test_host_send_and_receive(qtbot, tmp_path, relay, page):
    page.start_room()
    qtbot.waitUntil(lambda: page.code_label.text() != "", timeout=5000)
    assert page.copy_btn.isVisible()

    guest = Peer(relay)
    guest.session.join(page.code_label.text())
    qtbot.waitUntil(lambda: page.status.text() == "Connected", timeout=5000)
    assert guest.connected.wait(10)  # the page can be connected a moment before the guest is
    assert page.send_btn.isVisible() and not page.code_label.isVisible()

    # Send a file from the page; the guest accepts.
    out = tmp_path / "report.pdf"
    out.write_bytes(b"%PDF " + bytes(300_000))
    page.send_paths([out])
    assert guest.received.wait(10)
    assert guest.files == [("report.pdf", out.read_bytes())]
    qtbot.waitUntil(lambda: page.banner.title.text() == "Sent", timeout=5000)
    assert page.send_btn.isEnabled()

    # The guest sends one back; the page asks first.
    import threading

    threading.Thread(target=guest.session.send, args=([bytes_out("photo.jpg", b"jpeg" * 1000)],), daemon=True).start()
    qtbot.waitUntil(lambda: page.offer_card.isVisible(), timeout=5000)
    assert "1 file" in page.offer_text.text() and "photo.jpg" in page.offer_list.text()
    page.accept_btn.click()
    qtbot.waitUntil(lambda: page.banner.title.text() == "Received 1 file", timeout=5000)
    assert (tmp_path / "inbox" / "photo.jpg").read_bytes() == b"jpeg" * 1000

    page.leave_room()
    assert guest.closed.wait(10)
    assert guest.error == "peer-left"
    qtbot.waitUntil(lambda: page.stack.currentIndex() == 0, timeout=5000)


def test_decline(qtbot, relay, page):
    page.start_room()
    qtbot.waitUntil(lambda: page.code_label.text() != "", timeout=5000)
    guest = Peer(relay)
    guest.session.join(page.code_label.text())
    qtbot.waitUntil(lambda: page.status.text() == "Connected", timeout=5000)
    assert guest.connected.wait(10)  # the page can be connected a moment before the guest is
    import threading

    results = []
    threading.Thread(target=lambda: results.append(guest.session.send([bytes_out("a.txt", b"a")])), daemon=True).start()
    qtbot.waitUntil(lambda: page.offer_card.isVisible(), timeout=5000)
    page.decline_btn.click()
    qtbot.waitUntil(lambda: bool(results), timeout=5000)
    assert results[0].value == "declined"
    assert not page.offer_card.isVisible()


def test_join_checks_the_code(qtbot, relay, page):
    page.code_input.setText("hello")
    page.join_btn.click()
    assert page.code_issue.isVisible() and page.stack.currentIndex() == 0

    # A good code with no room behind it: the page goes back and says why.
    page.code_input.setText("42-guitar-orbit")
    page.join_btn.click()
    qtbot.waitUntil(lambda: page.banner.isVisible(), timeout=5000)
    assert page.stack.currentIndex() == 0
    assert "no room with that code" in page.banner.message.text()


def test_guest_side(qtbot, relay, page):
    host = Peer(relay)
    code = host.session.host()
    page.code_input.setText(code.replace("-", " ").upper())
    page.join_btn.click()
    qtbot.waitUntil(lambda: page.status.text() == "Connected", timeout=5000)
    assert host.connected.wait(5)
    assert page.is_busy()
    host.session.close()
    qtbot.waitUntil(lambda: page.banner.isVisible(), timeout=5000)
    assert page.banner.message.text() == "The other device left the room."
    assert not page.is_busy()
    assert page.session.state == State.CLOSED
