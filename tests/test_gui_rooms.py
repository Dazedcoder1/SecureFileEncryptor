"""The desktop Rooms page, against the in-memory relay."""

import pytest

pytest.importorskip("PySide6")

from room_relay import FakeRelay  # noqa: E402
from sfe.gui.pages import rooms_page  # noqa: E402
from sfe.rooms.session import State  # noqa: E402
from sfe.storage.settings import SettingsStore  # noqa: E402
from test_rooms import Peer, bytes_out, make_trip, tree  # noqa: E402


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
    assert page.qr.isVisible() and page.qr.text().endswith("#room=" + page.code_label.text())

    guest = Peer(relay)
    guest.session.join(page.code_label.text())
    qtbot.waitUntil(lambda: page.status.text() == "Connected", timeout=5000)
    assert guest.connected.wait(10)  # the page can be connected a moment before the guest is
    assert page.send_btn.isVisible() and not page.code_label.isVisible() and not page.qr.isVisible()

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


def test_send_a_folder_and_continue(qtbot, tmp_path, relay, page):
    import threading

    from sfe.rooms.files import Saver, collect

    page.start_room()
    qtbot.waitUntil(lambda: page.code_label.text() != "", timeout=5000)
    guest = Peer(relay, saver=Saver(tmp_path / "guest"))
    guest.session.join(page.code_label.text())
    qtbot.waitUntil(lambda: page.status.text() == "Connected", timeout=5000)
    assert page.send_folder_btn.isVisible()
    trip = make_trip(tmp_path / "mine")
    page.send_paths([trip])
    assert guest.received.wait(10)
    assert tree(tmp_path / "guest" / "Trip") == tree(trip)
    qtbot.waitUntil(lambda: page.banner.title.text() == "Sent", timeout=5000)

    # The guest sends a folder; the room closes part way; what arrived is kept.
    def cut(p):
        if p.incoming and p.done > 1024 * 1024:
            page.session._fail("lost-connection")  # noqa: SLF001

    page.bridge.on_progress = lambda p: (cut(p), page.bridge.progress.emit(p))  # type: ignore[method-assign]
    threading.Thread(target=guest.session.send, args=(collect([trip]).files,), daemon=True).start()
    qtbot.waitUntil(lambda: page.offer_card.isVisible(), timeout=5000)
    assert "Trip/day 1/beach.jpg" in page.offer_list.text()
    page.accept_btn.click()
    qtbot.waitUntil(lambda: page.stack.currentIndex() == 0, timeout=5000)
    assert "send the same files again" in page.banner.message.text()
    assert page.unfinished_card.isVisible()
    assert "0 of 4 files arrived" in page.unfinished_text.text()
