package iuss.vrs;

import basic.PairingUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * 论文：2019，Unlinkable and strongly accountable sanitizable signatures from verifiable ring signatures
 */
public class EVeR {

    NIZKP nizkp;
    Element g;
    Integer bytelength;

    public EVeR(Pairing pairing) {
        this.g = pairing.getG1().newRandomElement().getImmutable();
        this.nizkp = new NIZKP();
    }

    public List<Element> gen(Pairing pairing) {
        Element sk = pairing.getZr().newRandomElement().getImmutable();
        Element pk = g.powZn(sk).getImmutable();
        return new ArrayList<Element>(Arrays.asList(pk,sk));
    }

    /**
     *
     * @param pkL 公钥列表
     * @param messsage 签名消息
     * @param sk 签名者私钥
     * @param N
     * @return
     */
    public EVeRSignature sign(Pairing pairing,List<Element> pkL, byte[] messsage, Element sk,Integer N) {
        Element r = pairing.getZr().newRandomElement().getImmutable();
        byte[] m = messsage;
        byte[] byter = r.toBytes();
        byte[] mr = new byte[m.length + byter.length];
        System.arraycopy(m, 0, mr, 0, m.length);
        System.arraycopy(byter, 0, mr, m.length, byter.length);
        Element h = PairingUtils.MapByteArrayToGroup(pairing, mr, PairingUtils.PairingGroupType.G1);
        Element z = h.powZn(sk).getImmutable();
        List<NIZKStatement> statement = new ArrayList<>();
        for(int i =0;i<pkL.size();i++){
            NIZKStatement temps1 = new NIZKStatement(h, z, g, pkL.get(i));
            statement.add(temps1);
        }
        List<NIZKProof> P = nizkp.lEprove(pairing,statement, sk, N);
        EVeRSignature veRSignature = new EVeRSignature(r, z, P,nizkp.bytelength);
        return veRSignature;
    }

    public Integer ver(Pairing pairing,List<Element> pkL, byte[] messsage, EVeRSignature veRSignature) {
        byte[] m = messsage;
        byte[] byter = veRSignature.getR().toBytes();
        byte[] mr = new byte[m.length + byter.length];
        System.arraycopy(m, 0, mr, 0, m.length);
        System.arraycopy(byter, 0, mr, m.length, byter.length);
        Element h = PairingUtils.MapByteArrayToGroup(pairing, mr, PairingUtils.PairingGroupType.G1);
        List<NIZKStatement> statement = new ArrayList<>();
        for(int i =0;i<pkL.size();i++){
            NIZKStatement temps1 = new NIZKStatement(h, veRSignature.getZ(), g, pkL.get(i));
            statement.add(temps1);
        }
        int res = nizkp.lEverify(pairing,statement, veRSignature.getP(), veRSignature.getProofLength());
        return res;//1表示验证成功
    }

    public EVeRSignature proof(Pairing pairing,List<Element> pkL, byte[] messsage, EVeRSignature veRSignature, Element pk, Element sk) {
        byte[] m = messsage;
        byte[] byter = veRSignature.getR().toBytes();
        byte[] mr = new byte[m.length + byter.length];
        System.arraycopy(m, 0, mr, 0, m.length);
        System.arraycopy(byter, 0, mr, m.length, byter.length);
        Element h = PairingUtils.MapByteArrayToGroup(pairing, mr, PairingUtils.PairingGroupType.G1);
        Element zb = h.powZn(sk).getImmutable();
        List<NIZKStatement> statement = new ArrayList<>(Arrays.asList(new NIZKStatement(h, zb, g, pk)));
        List<NIZKProof> Pb = nizkp.lEprove(pairing,statement, sk, 0);//L=1
        EVeRSignature pi = new EVeRSignature(zb, Pb,nizkp.bytelength);
        return pi;
    }

    public Integer judge(Pairing pairing,List<Element> pkL, byte[] messsage, EVeRSignature veRSignature, Element pk, EVeRSignature pi) {
        byte[] m = messsage;
        byte[] byter = veRSignature.getR().toBytes();
        byte[] mr = new byte[m.length + byter.length];
        System.arraycopy(m, 0, mr, 0, m.length);
        System.arraycopy(byter, 0, mr, m.length, byter.length);
        Element h = PairingUtils.MapByteArrayToGroup(pairing, mr, PairingUtils.PairingGroupType.G1);
        List<NIZKStatement> statement = new ArrayList<>(Arrays.asList(new NIZKStatement(h, pi.getZ(), g, pk)));
        int b = nizkp.lEverify(pairing,statement, pi.getP(),pi.getProofLength());
        if (!(b == 1)) {
            return -1;
        } else if (veRSignature.getZ().equals(pi.getZ())) {
            return 1;
        } else {
            return 0;
        }
    }

    public static void main(String[] args) {
        Pairing curveParams = PairingFactory.getPairing("a.properties");
        Field G = curveParams.getG1();
        Field Zr = curveParams.getZr();
        EVeR eVeR = new EVeR(curveParams);
        List<Element> pk_sk = eVeR.gen(curveParams);
        List<Element> pk_sk1 = eVeR.gen(curveParams);
        List<Element> pkL = new ArrayList<>(Arrays.asList(pk_sk.get(0),pk_sk1.get(0)));
        String message = "hello world";
        EVeRSignature eVeRSignature = eVeR.sign(curveParams,pkL,message.getBytes(),pk_sk.get(1),0);
        int res1 = eVeR.ver(curveParams,pkL,message.getBytes(),eVeRSignature); //1表示验证成功
        System.out.println("ver: "+res1);
        EVeRSignature pi = eVeR.proof(curveParams,pkL,message.getBytes(),eVeRSignature,pk_sk.get(0),pk_sk.get(1));
        int res2 = eVeR.judge(curveParams,pkL,message.getBytes(),eVeRSignature,pk_sk.get(0),pi);
        System.out.println("judge: "+res2);
    }
}
