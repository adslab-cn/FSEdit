package p3s.sps;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import p3s.Params;

/**
 * Froth,2015,Efficient Fully Structure-Preserving Signatures for Large Messages
 */
public class SPS {
    Pairing pairing;
    Element g;
    Element h;
    Integer m;
    Integer n;
    public Element[] h_y;

    public void ppGen(Params params, Integer m, Integer n) {
        this.pairing = params.curveParams;
        this.g = params.g;
        this.h = params.h;
        this.m = m;
        this.n = n;
        this.h_y = new Element[n];
        for (int i = 0; i < h_y.length; i++) {
            h_y[i] = pairing.getG2().newRandomElement().getImmutable();
        }
    }

    public KeyPair_SPS keyGen() {
        Element[] u = new Element[m - 1];
        Element[] g_u = new Element[m - 1];
        for (int i = 0; i < u.length; i++) {
            u[i] = pairing.getZr().newRandomElement().getImmutable();
            g_u[i] = g.powZn(u[i]).getImmutable();
        }
        Element v = pairing.getZr().newRandomElement().getImmutable();
        Element g_v = g.powZn(v).getImmutable();
        PublicKey_SPS spsPublicKey = new PublicKey_SPS(g_u, g_v);
        SecretKey_SPS spsSecretKey = new SecretKey_SPS(u, v);
        KeyPair_SPS keyPair_SPS = new KeyPair_SPS(spsPublicKey, spsSecretKey);
        return keyPair_SPS;
    }

    public SPSSignature sign(SecretKey_SPS spsSecretKey, Element[] msg) {
        Element z = pairing.getZr().newRandomElement().getImmutable();
        Element r = z.invert().getImmutable();
        Element g_r = g.powZn(r).getImmutable();
        Element h_s = (this.h_y[0].mul(h.powZn(spsSecretKey.getV()))).powZn(z).getImmutable();
        Element[] h_t = new Element[m];
        Element tmp = h_s.powZn(spsSecretKey.getV()).getImmutable();
        for (int i = 0; i < m - 1; i++) {
            Element temp = msg[i].powZn(spsSecretKey.getU()[i]).mul(h_y[i].powZn(spsSecretKey.getV())).getImmutable();
            temp = temp.mul(tmp).getImmutable(); //for strongly unforgeable signatures
            temp = temp.powZn(z).getImmutable();
            h_t[i] = temp;
        }
        Element temp = msg[m - 1].mul(h_y[m - 1].powZn(spsSecretKey.getV())).getImmutable();
        temp = temp.mul(tmp).getImmutable(); //for strongly unforgeable signatures
        temp = temp.powZn(z).getImmutable();
        h_t[m - 1] = temp;
        SPSSignature spsSignature = new SPSSignature(g_r, h_s, h_t);
        spsSignature.setMsg(msg);
        return spsSignature;
    }

    public boolean verify(PublicKey_SPS spsPublicKey, Element[] msg, SPSSignature spsSignature) {
        Element e_r_s = pairing.pairing(spsSignature.getG_r(), spsSignature.getH_s()).getImmutable();
        Element e_r_s_right = pairing.pairing(g, h_y[0]).mul(pairing.pairing(spsPublicKey.getG_v(), h)).getImmutable();
        Boolean res = true;
        for (int i = 0; i < m - 1; i++) {
            Element left = pairing.pairing(spsSignature.getG_r(), spsSignature.getH_t()[i]).getImmutable();
            Element right = pairing.pairing(spsPublicKey.getG_u()[i], msg[i])
                    .mul(pairing.pairing(spsPublicKey.getG_v(), h_y[i])).getImmutable();
            right = right.mul(pairing.pairing(spsPublicKey.getG_v(), spsSignature.getH_s())).getImmutable();//for strongly unforgeable signatures
            if (!left.isEqual(right)) {
                res = false;
                System.out.println("SPS verify fail " + i);
                break;
            }
        }
        Element left = pairing.pairing(spsSignature.getG_r(), spsSignature.getH_t()[m - 1]).getImmutable();
        Element right = pairing.pairing(g, msg[m - 1])
                .mul(pairing.pairing(spsPublicKey.getG_v(), h_y[m - 1])).getImmutable();
        right = right.mul(pairing.pairing(spsPublicKey.getG_v(), spsSignature.getH_s())).getImmutable();//for strongly unforgeable signatures
        if (!left.isEqual(right)) {
            res = false;
            System.out.println("SPS verify fail 2_");
        }
        if (!e_r_s.isEqual(e_r_s_right)) {
            res = false;
            System.out.println("SPS verify fail 1");
        }
        return res;
    }

    public SPSSignature rand(PublicKey_SPS spsPublicKey, Element[] msg, SPSSignature spsSignature) {
        Element beta = pairing.getZr().newRandomElement().getImmutable();
        Element g_r_ = spsSignature.getG_r().powZn(beta.invert()).getImmutable();
        Element h_s_ = spsSignature.getH_s().powZn(beta).getImmutable();
        Element[] h_t_ = new Element[spsSignature.getH_t().length];
        for (int i = 0; i < h_t_.length; i++) {
            h_t_[i] = spsSignature.getH_t()[i].powZn(beta).getImmutable();
        }
        SPSSignature spsSignature_ = new SPSSignature(g_r_, h_s_, h_t_);
        return spsSignature_;
    }

    /**
     * when this signature is used in P3S ,set m=n=1
     */
    public static void main(String[] args) {
        Params params = new Params("params/MNT224.properties");
        Pairing pairing =params.curveParams;
        Integer m = 1;
        Integer n = 1;
        SPS sps = new SPS();
        sps.ppGen(params,m, n);
        KeyPair_SPS spsPublicSecretKey = sps.keyGen();
        Element[] msg = new Element[m];
        for (int i = 0; i < msg.length; i++) {
            msg[i] = pairing.getG2().newRandomElement().getImmutable();
        }
        SPSSignature spsSignature = sps.sign(spsPublicSecretKey.getSk_sign(), msg);
        Boolean res = sps.verify(spsPublicSecretKey.getPk_sign(), msg, spsSignature);
        if (res) {
            System.out.println("SPS verify ok");
        } else {
            System.out.println("SPS verify no");
        }
        // when the signature is strongly unforgeable signatures, the following test will pass
        // when the signature is not strongly unforgeable signatures, the following test will fail
        SPSSignature spsSignature_ = sps.rand(spsPublicSecretKey.getPk_sign(), msg, spsSignature);
        Boolean res_ = sps.verify(spsPublicSecretKey.getPk_sign(), msg, spsSignature_);
        if (res_) {
            System.out.println("SPS rand verify ok");
        } else {
            System.out.println("SPS rand verify no");
        }
    }
}
