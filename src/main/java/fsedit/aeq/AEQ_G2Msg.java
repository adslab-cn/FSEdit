package fsedit.aeq;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;

public class AEQ_G2Msg {
    public AEQMasterPublicKey setup(Pairing pairing, String[] U, int L, Element g, Element h) {
        Map<String, Element[]> zxi = new HashMap<>();
        Map<String, Element[]> Zxi = new HashMap<>();
        for (String x : U) {
            Element[] zx = new Element[L];
            Element[] hzx = new Element[L];
            for (int i = 0; i < L; i++) {
                Element tm = pairing.getZr().newRandomElement().getImmutable();
                zx[i] = tm;
                hzx[i] = g.powZn(tm).getImmutable();
            }
            zxi.put(x, zx);
            Zxi.put(x, hzx);
        }
        AEQPublicKey pk = new AEQPublicKey(pairing, U, L, g, h, Zxi);
        AEQMasterPublicKey aeqMasterPublicKey = new AEQMasterPublicKey(pk, zxi);
        return aeqMasterPublicKey;
    }

    public AEQSignKey keygen(AEQPublicKey spk, Map<String, Element[]> ssk, String[] R) {
        Pairing pairing = spk.getPairing();
        Element t = pairing.getZr().newRandomElement().getImmutable();
        Element[] zx_hat = new Element[spk.getL()];
        for (int i = 0; i < spk.getL(); i++) {
            Element temp = pairing.getZr().newZeroElement().getImmutable();
            for (String x : R) {
                temp = temp.add(ssk.get(x)[i].mulZn(t)).getImmutable();
            }
            zx_hat[i] = temp;
        }
        Element g_hat = spk.getG().powZn(t.invert()).getImmutable();
        Element h_hat = spk.getH().powZn(t.invert()).getImmutable();
        AEQSignKey rk = new AEQSignKey(zx_hat, g_hat, h_hat);
        return rk;
    }

    public AEQSignature sign(AEQPublicKey spk, AEQSignKey rk, ArrayList<Element> M) {
        Pairing pairing = spk.getPairing();
        Element y = pairing.getZr().newRandomElement().getImmutable();
        Element Y0 = pairing.getG2().newOneElement().getImmutable();
        Element[] zx_hat = rk.getZi_hat();
        for (int i = 0; i < spk.getL(); i++) {
            Y0 = Y0.mul(M.get(i).powZn(y.mul(zx_hat[i]))).getImmutable();
        }
        Element Y1 = rk.getG_hat().powZn(y.invert()).getImmutable();
        Element Y2 = rk.getH_hat().powZn(y.invert()).getImmutable();
        AEQSignature u = new AEQSignature(Y0, Y1, Y2);
        u.setM(M);
        return u;
    }

    public AEQSignature chgrep(AEQPublicKey spk, ArrayList<Element> M, AEQSignature u, Element s) {
        Pairing pairing = spk.getPairing();
        Element phi = pairing.getZr().newRandomElement().getImmutable();
        Element Y0 = u.getY0().powZn(s.mul(phi)).getImmutable();
        Element Y1 = u.getY1().powZn(phi.invert()).getImmutable();
        Element Y2 = u.getY2().powZn(phi.invert()).getImmutable();
        AEQSignature up = new AEQSignature(Y0, Y1, Y2);
        ArrayList<Element> Mp = new ArrayList<>();
        for (int i = 0; i < u.getM().size(); i++) {
            Mp.add(u.getM().get(i).powZn(s).getImmutable());
        }
        up.setM(Mp);
        return up;
    }

    public AEQSignature chgrep(AEQPublicKey spk, AEQSignature u, Element s) {
        Pairing pairing = spk.getPairing();
        Element phi = pairing.getZr().newRandomElement().getImmutable();
        Element Y0 = u.getY0().powZn(s.mul(phi)).getImmutable();
        Element Y1 = u.getY1().powZn(phi.invert()).getImmutable();
        Element Y2 = u.getY2().powZn(phi.invert()).getImmutable();
        AEQSignature up = new AEQSignature(Y0, Y1, Y2);
        return up;
    }

    public Boolean verify(AEQPublicKey spk, String[] R, AEQSignature u) {
        Pairing pairing = spk.getPairing();
//        Boolean res1 = pairing.pairing(u.getY1(),spk.getH()).isEqual(pairing.pairing(spk.getG(),u.getY2()));
//        Element e_Y0_Y2 = pairing.pairing(u.getY0(),u.getY2());
        Boolean res1 = pairing.pairing(u.getY1(), spk.getH()).isEqual(pairing.pairing(spk.getG(), u.getY2()));//G2
        Element e_Y1_Y0 = pairing.pairing(u.getY1(), u.getY0());//G2
        Element temp = pairing.getGT().newOneElement().getImmutable();
        Map<String, Element[]> Zxi = spk.getSpk();
        ArrayList<Element> vi = new ArrayList<>(u.getM());
        for (int i = 0; i < spk.getL(); i++) {
            Element tmpZ = pairing.getG1().newOneElement().getImmutable();
            for (String x : R) {
                tmpZ = tmpZ.mul(Zxi.get(x)[i]).getImmutable();
            }
            temp = temp.mul(pairing.pairing(tmpZ, vi.get(i))).getImmutable();
        }
        Boolean res2 = temp.isEqual(e_Y1_Y0);
        if (!res1) {
            System.out.println("AEQ verify error 1");
            return false;
        }
        if (!res2) {
            System.out.println("AEQ verify error 2");
            return false;
        }
        return true;
    }

    public ArrayList<Element> msgGhg(ArrayList<Element> M, Element mu) {
        ArrayList<Element> res = new ArrayList<>();
        for (int i = 0; i < M.size(); i++) {
            res.add(M.get(i).powZn(mu).getImmutable());
        }
        return res;
    }

    public static void main(String[] args) {
        Pairing pairing = PairingFactory.getPairing("params/MNT224.properties");
        String[] U = new String[]{"1", "2", "3"};
        String[] R = new String[]{"1", "2"};
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();
        int L = 3;
        ArrayList<Element> M = new ArrayList<>();
        for (int i = 0; i < L; i++) {
            M.add(pairing.getG2().newRandomElement().getImmutable());
        }
        AEQ_G2Msg aeq = new AEQ_G2Msg();
        AEQMasterPublicKey aeqMasterPublicKey = aeq.setup(pairing, U, L, g, h);
        AEQPublicKey spk = aeqMasterPublicKey.getPk();
        Map<String, Element[]> ssk = aeqMasterPublicKey.getSsk();
        AEQSignKey rk = aeq.keygen(spk, ssk, R);
        AEQSignature u = aeq.sign(spk, rk, M);
        Boolean res1 = aeq.verify(spk, R, u);
        if (res1) {
            System.out.println("sig ok");
        } else {
            System.out.println("sig no");
        }
        Element s = pairing.getZr().newRandomElement().getImmutable();
        AEQSignature up = aeq.chgrep(spk, M, u, s);
        Boolean res2 = aeq.verify(spk, R, up);
        if (res2) {
            System.out.println("sigCh ok");
        } else {
            System.out.println("sigCh no");
        }
    }

}
