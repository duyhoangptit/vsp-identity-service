package vn.hsr.ticket.identity.device.infrastructure.crypto;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import java.security.KeyPairGenerator;
import org.junit.jupiter.api.Test;
import vn.hsr.ticket.identity.device.domain.DeviceKeyMessage;
import vn.hsr.ticket.identity.device.domain.DeviceKeyMessage.Purpose;
import vn.hsr.ticket.identity.support.TestDeviceKeys;

class JcaDeviceKeyVerifierTest {

    private final JcaDeviceKeyVerifier verifier = new JcaDeviceKeyVerifier();

    @Test
    void chu_ky_dung_duoc_chap_nhan() {
        var k = TestDeviceKeys.generate();
        byte[] msg = DeviceKeyMessage.of(Purpose.LOGIN, "c1", "n1");
        assertThat(verifier.verify(k.spki(), msg, k.sign(msg))).isTrue();
    }

    @Test
    void chu_ky_tren_thong_diep_khac_bi_tu_choi() {
        var k = TestDeviceKeys.generate();
        byte[] sig = k.sign(DeviceKeyMessage.of(Purpose.REGISTER, "c1", "n1"));
        assertThat(verifier.verify(k.spki(), DeviceKeyMessage.of(Purpose.LOGIN, "c1", "n1"), sig)).isFalse();
    }

    @Test
    void chu_ky_cua_khoa_khac_bi_tu_choi() {
        var k = TestDeviceKeys.generate();
        var other = TestDeviceKeys.generate();
        byte[] msg = DeviceKeyMessage.of(Purpose.LOGIN, "c1", "n1");
        assertThat(verifier.verify(k.spki(), msg, other.sign(msg))).isFalse();
    }

    @Test
    void chu_ky_hong_tra_false() {
        var k = TestDeviceKeys.generate();
        byte[] msg = DeviceKeyMessage.of(Purpose.LOGIN, "c1", "n1");
        assertThat(verifier.verify(k.spki(), msg, new byte[] {1, 2, 3})).isFalse();
    }

    @Test
    void khoa_khong_phai_p256_bi_tu_choi() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        assertThat(verifier.isSupported(TestDeviceKeys.generate("secp384r1").spki())).isFalse();
        assertThat(verifier.isSupported(rsa.generateKeyPair().getPublic().getEncoded())).isFalse();
        assertThat(verifier.isSupported(new byte[] {0})).isFalse();
        assertThat(verifier.isSupported(TestDeviceKeys.generate().spki())).isTrue();
    }

    @Test
    void thong_diep_dung_dinh_dang() {
        assertThat(new String(DeviceKeyMessage.of(Purpose.LOGIN, "abc", "xyz"), UTF_8))
                .isEqualTo("idn-devkey-v1:LOGIN:abc:xyz");
    }
}
