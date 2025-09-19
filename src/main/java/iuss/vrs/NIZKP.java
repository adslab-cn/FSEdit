package iuss.vrs;

import basic.PairingUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.util.*;

public class NIZKP {
    public Integer bytelength;
    /**
     * NIZK证明生成
     * @param statement 一组声明
     * @param witness 隐藏的秘密值
     * @param N 需要隐藏的witness在数组中的位置
     * @return 一组证据
     */
    public List<NIZKProof> lEprove(Pairing pairing,List<NIZKStatement> statement, Element witness, Integer N) {
        List<NIZKProof> proof = new ArrayList<>();
        //单独处理需要隐藏的witness
        Element rj = pairing.getZr().newRandomElement().getImmutable();
        Element Rj = statement.get(N).getG().powZn(rj).getImmutable();
        Element Sj = statement.get(N).getH().powZn(rj).getImmutable();
        Element sumci = pairing.getZr().newOneElement().getImmutable();
        bytelength = 0;
        bytelength += Rj.toBytes().length;
        bytelength += Sj.toBytes().length;
        for (int i = 0; i < statement.size(); i++) {
            if (i != N) {
                Element ci = pairing.getZr().newRandomElement().getImmutable();
                Element ri = pairing.getZr().newRandomElement().getImmutable();
                Element tmpRi = statement.get(i).getG().powZn(ri).div(statement.get(i).getY().powZn(ci)).getImmutable();
                Element tmpSi = statement.get(i).getH().powZn(ri).div(statement.get(i).getZ().powZn(ci)).getImmutable();
                sumci = sumci.mul(ci).getImmutable();
                proof.add(new NIZKProof(tmpRi, tmpSi, ci, ri));
                bytelength += tmpRi.toBytes().length;
                bytelength += tmpSi.toBytes().length;
            } else {
                proof.add(null);
            }
        }
        byte[] temp = new byte[bytelength];
        int count = 0;
        proof.set(N, new NIZKProof(Rj, Sj, null, null));
        for (int i = 0; i < statement.size(); i++) {
            byte[] t1 = proof.get(i).getR().toBytes();
            byte[] t2 = proof.get(i).getS().toBytes();
            System.arraycopy(t1, 0, temp, count, t1.length);
            count += t1.length;
            System.arraycopy(t2, 0, temp, count, t2.length);
            count += t2.length;
        }
        Element c = PairingUtils.MapByteArrayToGroup(pairing, temp, PairingUtils.PairingGroupType.Zr);
        Element cj = c.div(sumci).getImmutable();
        Element gammaj = rj.add(cj.mul(witness)).getImmutable();
        proof.set(N, new NIZKProof(Rj, Sj, cj, gammaj));
        return proof;
    }

    /**
     * NIZK验证算法
     * @param statement 一组声明
     * @param proof 一组证据
     * @param bytelength 证据中元素的bite长度总和
     * @return 成功为1，失败为0
     */
    public int lEverify(Pairing pairing,List<NIZKStatement> statement, List<NIZKProof> proof,int bytelength) {
        byte[] temp = new byte[bytelength];
        int count = 0;
        Element sumci = pairing.getZr().newOneElement().getImmutable();
        for (int i = 0; i < statement.size(); i++) {
            byte[] ri = proof.get(i).getR().toBytes();
            byte[] si = proof.get(i).getS().toBytes();
            System.arraycopy(ri, 0, temp, count, ri.length);
            count += ri.length;
            System.arraycopy(si, 0, temp, count, si.length);
            count += si.length;
            Element ci = proof.get(i).getC().getImmutable();
            sumci = sumci.mul(ci).getImmutable();
            boolean re1 = statement.get(i).getG().powZn(proof.get(i).getGamma()).isEqual( proof.get(i).getR().mul(statement.get(i).getY().powZn(proof.get(i).getC())) );
            boolean re2 = statement.get(i).getH().powZn(proof.get(i).getGamma()).isEqual( proof.get(i).getS().mul(statement.get(i).getZ().powZn(proof.get(i).getC())) );
            if (!re1 || !re2) {
                System.out.println("nizk mistake one: " + i);
                return 0;
            }
//            if (!re2) {
//                System.out.println("nizk mistake one res2: " + i);
//                return 0;
//            }
        }
        Element c = PairingUtils.MapByteArrayToGroup(pairing, temp, PairingUtils.PairingGroupType.Zr);
        if (!sumci.isEqual(c)) {
            System.out.println("nizk mistake two ");
            return 0;
        }
        return 1;
    }

    public static void main(String[] args) {
        Pairing curveParams = PairingFactory.getPairing("a.properties");
        Field G = curveParams.getG1();
        Field Zr = curveParams.getZr();
        NIZKP nizkp = new NIZKP();
        Element g = G.newRandomElement().getImmutable();
        Element sk = Zr.newRandomElement().getImmutable();
        Element pk = g.powZn(sk).getImmutable();
        Element r = Zr.newRandomElement().getImmutable();
        String message = "hello world";
        byte[] m = message.getBytes();
        byte[] tmr = r.toBytes();
        byte[] tmh = new byte[m.length + tmr.length];
        System.arraycopy(m, 0, tmh, 0, m.length);
        System.arraycopy(tmr, 0, tmh, m.length, tmr.length);
        Element h = G.newElementFromBytes(tmh).getImmutable();//需把hash值最后应为群元素，否则不能验证成功
        Element z = h.powZn(sk).getImmutable();

        Element g1 = G.newRandomElement().getImmutable();
        Element sk1 = Zr.newRandomElement().getImmutable();
        Element pk1 = g1.powZn(sk1).getImmutable();
        Element r1 = Zr.newRandomElement().getImmutable();
        String message1 = "hello";
        byte[] m1 = message1.getBytes();
        byte[] tmr1 = r1.toBytes();
        byte[] tmh1 = new byte[m1.length + tmr1.length];
        System.arraycopy(m1, 0, tmh1, 0, m1.length);
        System.arraycopy(tmr1, 0, tmh1, m1.length, tmr1.length);
        Element h1 = G.newElementFromBytes(tmh1).getImmutable();//需把hash值最后应为群元素，否则不能验证成功
        Element z1 = h1.powZn(sk1).getImmutable();

        List<NIZKStatement> statement = new ArrayList<>();
        statement.add(new NIZKStatement(h, z, g, pk));
        statement.add(new NIZKStatement(h1, z1, g1, pk1));

        List<NIZKProof> proof = nizkp.lEprove(curveParams,statement, sk, 0);
        int res = nizkp.lEverify(curveParams,statement, proof,nizkp.bytelength);
        System.out.println(res);
    }
}
