package p3s.CSEnc;

import basic.utils.PairingUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import p3s.Params;

import java.util.Arrays;

/**
 * 1998.A practical public key cryptosystem provably secure against adaptive chosen ciphertext attack.
 */
public class CSEncryption {
    Pairing pairing;
    Element g1;
    Element g2;

    public void ppGen(Params params) {
        this.pairing = params.curveParams;
        Element g1 = params.g;
        Element x = pairing.getZr().newRandomElement().getImmutable();
        Element g2 = g1.powZn(x).getImmutable();
        this.g1 = g1;
        this.g2 = g2;
    }

    public KeyPair_CS kGen() {
        Element x1 = pairing.getZr().newRandomElement().getImmutable();
        Element x2 = pairing.getZr().newRandomElement().getImmutable();
        Element y1 = pairing.getZr().newRandomElement().getImmutable();
        Element y2 = pairing.getZr().newRandomElement().getImmutable();
        Element z = pairing.getZr().newRandomElement().getImmutable();
        Element c = g1.powZn(x1).mul(g2.powZn(x2)).getImmutable();
        Element d = g1.powZn(y1).mul(g2.powZn(y2)).getImmutable();
        Element h = g1.powZn(z).getImmutable();
        PublicKey_CS csPublicKey = new PublicKey_CS(g1, g2, c, d, h);
        SecretKey_CS csSecretKey = new SecretKey_CS(x1, x2, y1, y2, z);
        KeyPair_CS csPublicSecretKey = new KeyPair_CS(csPublicKey, csSecretKey);
        return csPublicSecretKey;
    }

    public CipherText_CS enc(PublicKey_CS csPublicKey, Element msg) {
        Element r = pairing.getZr().newRandomElement().getImmutable();
        Element u1 = csPublicKey.getG1().powZn(r).getImmutable();
        Element u2 = csPublicKey.getG2().powZn(r).getImmutable();
        Element e = csPublicKey.getH().powZn(r).mul(msg).getImmutable();
        byte[] H = new byte[u1.toBytes().length + u2.toBytes().length + e.toBytes().length];
        System.arraycopy(u1.toBytes(), 0, H, 0, u1.toBytes().length);
        System.arraycopy(u2.toBytes(), 0, H, u1.toBytes().length, u2.toBytes().length);
        System.arraycopy(e.toBytes(), 0, H, (u1.toBytes().length + u2.toBytes().length), e.toBytes().length);
        Element a = PairingUtils.MapByteArrayToGroup(pairing, H, PairingUtils.PairingGroupType.Zr);
        Element v = csPublicKey.getC().powZn(r).mul(csPublicKey.getD().powZn(r.mul(a))).getImmutable();
//        boolean res= (csPublicKey.getC().mul(csPublicKey.getD().powZn(a))).powZn(r).isEqual(v);
        CipherText_CS csCipherText = new CipherText_CS(u1, u2, e, v);
        csCipherText.setR(r);
        csCipherText.setA(a);
        return csCipherText;
    }

    public Element dec(SecretKey_CS csSecretKey, CipherText_CS csCipherText) {
        Element u1 = csCipherText.getU1();
        Element u2 = csCipherText.getU2();
        Element e = csCipherText.getE();
        byte[] H = new byte[u1.toBytes().length + u2.toBytes().length + e.toBytes().length];
        System.arraycopy(u1.toBytes(), 0, H, 0, u1.toBytes().length);
        System.arraycopy(u2.toBytes(), 0, H, u1.toBytes().length, u2.toBytes().length);
        System.arraycopy(e.toBytes(), 0, H, (u1.toBytes().length + u2.toBytes().length), e.toBytes().length);
//        byte[] H  = PairingUtils.mergeMultipleArrays(Arrays.asList(u1.toBytes(),u2.toBytes(),e.toBytes()));
        Element a = PairingUtils.MapByteArrayToGroup(pairing, H, PairingUtils.PairingGroupType.Zr);
        System.out.println("CS a: "+a);
        Element temp = u1.powZn(csSecretKey.getX1().add(csSecretKey.getY1().mul(a)))
                .mul(u2.powZn(csSecretKey.getX2().add(csSecretKey.getY2().mul(a)))).getImmutable();
        if (!temp.isEqual(csCipherText.getV())) {
            System.out.println("cs dec error");
            return null;
        }
        Element recoverMsg = csCipherText.getE().div(u1.powZn(csSecretKey.getZ())).getImmutable();
        return recoverMsg;
    }

    public Boolean kVrf(SecretKey_CS csSecretKey, PublicKey_CS csPublicKey) {
        Boolean res = true;
        Element tmpC = csPublicKey.getG1().powZn(csSecretKey.getX1()).mul(csPublicKey.getG2().powZn(csSecretKey.getX2())).getImmutable();
        Element tmpD = csPublicKey.getG1().powZn(csSecretKey.getY1()).mul(csPublicKey.getG2().powZn(csSecretKey.getY2())).getImmutable();
        Element tmpH = csPublicKey.getG1().powZn(csSecretKey.getZ()).getImmutable();
        if (!csPublicKey.getC().isEqual(tmpC)) {
            res = false;
        }
        if (!csPublicKey.getD().isEqual(tmpD)) {
            res = false;
        }
        if (!csPublicKey.getH().isEqual(tmpH)) {
            res = false;
        }
        return res;
    }
}



