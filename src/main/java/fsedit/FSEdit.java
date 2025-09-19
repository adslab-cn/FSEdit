package fsedit;

import fsedit.aeq.*;
import fsedit.pes.*;
import basic.PKE.AESCoder;
import basic.utils.PairingUtils;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.util.*;

public class FSEdit {
    PES pes;
    AEQ_G2Msg aeq;

    public FSEditMasterPublicKey setup(Pairing pairing, String[] U, int[] param, int L) {
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();
        pes = new PES();
        PESPublicKey mpk_pes = pes.setup(pairing, U, g, h, param);
        aeq = new AEQ_G2Msg();
        AEQMasterPublicKey mpk_aeq = aeq.setup(pairing, U, L + 1, g, h);
        FSEditMasterKey mk = new FSEditMasterKey(pes.getMsk(),null,null, mpk_aeq.getSsk());
        FSEditPublicKey pk = new FSEditPublicKey(pairing, U, param, L + 1, g, h, mpk_pes, mpk_aeq.getPk());
        FSEditMasterPublicKey mpk = new FSEditMasterPublicKey(pk, mk);
        return mpk;
    }

    public FSEditSignKey ekgen(FSEditPublicKey pk, FSEditMasterKey mk, String[] R,Map<String, Long> detailTime) {
        long begin = System.currentTimeMillis();
        PESAttributeKey akr = pes.keygen(pk.getPk(), mk.getMk(), R);
        long end = System.currentTimeMillis();
        detailTime.put("pesKgenTime",end-begin);
        begin = System.currentTimeMillis();
        AEQSignKey rkr = aeq.keygen(pk.getSpk(), mk.getSsk(), R);
        end = System.currentTimeMillis();
        detailTime.put("aeqKgenTime",end-begin);
        FSEditSignKey ekr = new FSEditSignKey(akr, rkr);
        return ekr;
    }

    public PESAttributeKey skgen(FSEditPublicKey pk, FSEditMasterKey mk, String[] S) {
        PESAttributeKey sks = pes.keygen(pk.getPk(), mk.getMk(), S);
        return sks;
    }

    public PESAttributeKey skpun(FSEditPublicKey pk, String msg,PESAttributeKey sks) {
        PESAttributeKey res = pes.puncture(pk.getPk(),msg,sks);
        return res;
    }

    public FSEditCiphertext encrypt(FSEditPublicKey pk,String tao, List<byte[]> msgByte, String T
            , String P, List<Integer> K, FSEditSignKey ekr) throws Exception {
        Pairing pairing = pk.getPairing();
        ArrayList<Element> Xi = new ArrayList<>();//EQS加密消息
        ArrayList<Element> Yi = new ArrayList<>();
        ArrayList<Element> Zi = new ArrayList<>();
        ArrayList<Element> zi = new ArrayList<>();
        Element tempyi;
        Element tempzi;
        Element temp;
        for (int i = 0; i < pk.getL(); i++) {
            tempyi = pairing.getZr().newRandomElement().getImmutable();
            tempzi = pairing.getZr().newRandomElement().getImmutable();
            zi.add(tempzi);
            temp = pk.getH().powZn(tempyi).getImmutable();
            Yi.add(temp);
            Zi.add(temp.powZn(tempzi).getImmutable());
        }
        AEQSignature u = aeq.sign(pk.getSpk(),ekr.getRkr(),Yi);
        AEQSignature n = aeq.sign(pk.getSpk(),ekr.getRkr(),Zi);
        ArrayList<Element> zeTa_i = new ArrayList<>();
        List<byte[]> zeTa_iByte = new ArrayList<>();
        for (int i = 0; i < pk.getL()-1; i++) {
            if (K.contains(i)) {
                zeTa_i.add(zi.get(i));
            } else {
                zeTa_i.add(pairing.getZr().newZeroElement().getImmutable());
            }
            byte[] bytei = String.valueOf(i).getBytes();
            byte[] bytem = msgByte.get(i);
            byte[] im = new byte[bytei.length + bytem.length];
            System.arraycopy(bytei, 0, im, 0, bytei.length);
            System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
            Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G1);

            Element sigma = Hm.powZn(zi.get(i)).getImmutable();
            Xi.add(sigma);
            zeTa_iByte.add(zeTa_i.get(i).toBytes());
        }
        String delta = tao+T+P;

        zeTa_i.add(pairing.getZr().newZeroElement().getImmutable());
        byte[] bytei = String.valueOf(pk.getL()-1).getBytes();
        byte[] bytem = delta.getBytes();
        byte[] im = new byte[bytei.length + bytem.length];
        System.arraycopy(bytei, 0, im, 0, bytei.length);
        System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
        Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G1);
        Element sigmat = Hm.powZn(zi.get(pk.getL()-1)).getImmutable();
        Xi.add(sigmat);
        zeTa_iByte.add(zeTa_i.get(pk.getL()-1).toBytes());

        JSONObject encMsg = new JSONObject();
        encMsg.put("K", K);
        encMsg.put("zeTa_i", zeTa_iByte);
        byte[] gamaByte = encMsg.toString().getBytes();
        Element sessionKey = pairing.getGT().newRandomElement().getImmutable();
        PESCiphertext cs = pes.enc(pk.getPk(), sessionKey, P);
        byte[] aesBuf = AESCoder.encrypt(sessionKey.toBytes(), gamaByte);
        PESSignature sigma=pes.sign(pk.getPk(),tao,P,ekr.getAkr());

        FSEditSignature pi = new FSEditSignature(Xi,Yi,Zi,u,n,sigma,cs,aesBuf);
        pi.setMsgByte(msgByte);
        pi.setTao(tao);
        pi.setSignPolicy(P);
        pi.setZeTa_i(zeTa_i);

        Element sessionKey1 = pairing.getGT().newRandomElement().getImmutable();
        PESCiphertext c = pes.enc(pk.getPk(), sessionKey1, T);
        JSONObject cMsg = new JSONObject();
        cMsg.put("msgByte", msgByte);
        cMsg.put("tao", tao);
        byte[] aesBuf1 = AESCoder.encrypt(sessionKey1.toBytes(), cMsg.toString().getBytes());
        FSEditCiphertext ct = new FSEditCiphertext(c,aesBuf1,pi);
        ct.setEncryptPolicy(T);
        return ct;
    }

    public String dec(FSEditPublicKey pk,FSEditCiphertext ct,PESAttributeKey sks) throws Exception {
        Pairing pairing = pk.getPairing();
        Element decM = pes.dec(pk.getPk(),ct.getC(),sks);
        byte[] decryptMessage = AESCoder.decrypt(decM.toBytes(), ct.getAesBufc());
        String msg = new String(decryptMessage);
        JSONObject decryptMsgObj = JSONObject.parseObject(msg);
        String tao = decryptMsgObj.get("tao").toString();
        FSEditSignature pi = ct.getPi();
        Boolean bi = true;
        for(int i=0;i<pk.getL()-1;i++){
            if(bi){
                byte[] bytei = String.valueOf(i).getBytes();
                byte[] bytem = pi.getMsgByte().get(i);
                byte[] im = new byte[bytei.length + bytem.length];
                System.arraycopy(bytei, 0, im, 0, bytei.length);
                System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
                Element Hm =PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G1);
                bi = pairing.pairing(pi.getXi().get(i),pi.getYi().get(i))
                        .isEqual(pairing.pairing(Hm,pi.getZi().get(i)));
                if(!bi){
                    System.out.println("PSEdit verify error occur: "+i);
                    break;
                }
            }
        }
        byte[] bytei = String.valueOf(pk.getL()-1).getBytes();
        String delta = tao+ct.getEncryptPolicy()+pi.getSignPolicy();
        byte[] bytem = delta.getBytes();
        byte[] im = new byte[bytei.length + bytem.length];
        System.arraycopy(bytei, 0, im, 0, bytei.length);
        System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
        Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G1);
        bi = pairing.pairing(pi.getXi().get(pk.getL()-1),pi.getYi().get(pk.getL()-1))
                .isEqual(pairing.pairing(Hm,pi.getZi().get( pk.getL()-1 )));
        if(!bi){
            System.out.println("FSEdit verify error occur: "+(pk.getL()-1));
        }
        Boolean res1 =aeq.verify(pk.getSpk(),sks.getS(),pi.getU());
        Boolean res2 =aeq.verify(pk.getSpk(),sks.getS(),pi.getN());
        Boolean res3=pes.verify(pk.getPk(),pi.getSignPolicy(),pi.getSigma());
        if(!res1){
            System.out.println("FSEdit verify eqs fail 1");
        }
        if(!res2){
            System.out.println("FSEdit verify eqs fail 2");
        }
        if(!res3){
            System.out.println("FSEdit verify pes fail ");
        }
        return tao;
    }

    public FSEditCiphertext sanitize(FSEditPublicKey pk,String encryptPolicy,FSEditSignature pi,String tao,List<byte[]> msgByteChg,List<Integer> dm,PESAttributeKey sks) throws Exception {
        Pairing pairing = pk.getPairing();
        Element aesk = pes.dec(pk.getPk(),pi.getCs(),sks);
        byte[] decryptMessage = AESCoder.decrypt(aesk.toBytes(), pi.getAesBufcs());
        String msg = new String(decryptMessage);
        JSONObject decryptMsgObj = JSONObject.parseObject(msg);
        List<Integer> K = JSONArray.parseArray(decryptMsgObj.get("K").toString()).toJavaList(Integer.class);

        Element r = pairing.getZr().newRandomElement().getImmutable();
        Element s = pairing.getZr().newRandomElement().getImmutable();
        Element rs = r.mulZn(s).getImmutable();
        AEQSignature uChg = aeq.chgrep(pk.getSpk(), pi.getU().getM(),pi.getU(),r);
        AEQSignature nChg = aeq.chgrep(pk.getSpk(),pi.getN().getM(),pi.getN(),rs);
        ArrayList<Element> YiChg = new ArrayList<>(uChg.getM());
        ArrayList<Element> ZiChg = new ArrayList<>(nChg.getM());

        ArrayList<Element> XiChg = new ArrayList<>(pi.getXi());
        ArrayList<Element> zeTa_iChg = new ArrayList<>(pi.getZeTa_i());
        List<byte[]> zeTa_iChgByte = new ArrayList<>();
        for (int i = 0; i < pk.getL(); i++) {
            zeTa_iChg.set(i, zeTa_iChg.get(i).mul(s).getImmutable());
            zeTa_iChgByte.add(zeTa_iChg.get(i).toBytes());
            if (dm.contains(i)) {
                byte[] bytei = String.valueOf(i).getBytes();
                byte[] bytem = msgByteChg.get(i);
                byte[] im = new byte[bytei.length + bytem.length];
                System.arraycopy(bytei, 0, im, 0, bytei.length);
                System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
                Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G1);
                XiChg.set(i, Hm.powZn(zeTa_iChg.get(i)).getImmutable());
            } else {
                XiChg.set(i, XiChg.get(i).powZn(s).getImmutable());
            }
        }
        JSONObject encMsg = new JSONObject();
        encMsg.put("K", K);
        encMsg.put("zeTa_i", zeTa_iChgByte);
        byte[] gamaByte = encMsg.toString().getBytes();
        Element sessionKey = pairing.getGT().newRandomElement().getImmutable();

        PESCiphertext cs = pes.enc(pk.getPk(), sessionKey,pi.getSignPolicy());
        byte[] aesBuf = AESCoder.encrypt(sessionKey.toBytes(), gamaByte);
        PESSignature sigmaChg=pes.sign(pk.getPk(),tao,pi.getSignPolicy(),sks);
        FSEditSignature piChg = new FSEditSignature(XiChg,YiChg,ZiChg,uChg,nChg,sigmaChg,cs,aesBuf);
        piChg.setMsgByte(msgByteChg);
        piChg.setZeTa_i(zeTa_iChg);

        Element sessionKey1Chg = pairing.getGT().newRandomElement().getImmutable();
        PESCiphertext cChg = pes.enc(pk.getPk(), sessionKey1Chg,encryptPolicy );
        JSONObject cMsgChg = new JSONObject();
        cMsgChg.put("msgByte", msgByteChg);
        cMsgChg.put("tao", tao);
        byte[] aesBuf1Chg = AESCoder.encrypt(sessionKey1Chg.toBytes(), cMsgChg.toString().getBytes());
        FSEditCiphertext ctChg = new FSEditCiphertext(cChg,aesBuf1Chg,pi);
        ctChg.setEncryptPolicy(encryptPolicy);
        return ctChg;
    }

    public static void main(String[] args) {
        Pairing pairing =  PairingFactory.getPairing("params/MNT224.properties") ;
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();
        List<Integer> K = new ArrayList<>(Arrays.asList(0,1,2));
        String message="00,11,22,33,44,55,66,77,88,99";
        String[] re = message.split(",");
        List<byte[]> m = new ArrayList<>();
        for(int i=0;i<re.length;i++){
            m.add(re[i].getBytes());
        }
        String tao="tao";
        List<Integer> dm = new ArrayList<>(Arrays.asList(0,1));//允许修改的消息的下标
        String messageChg="01,10,22,33,44,55,66,77,88,99";
        List<byte[]> msan = m;
        msan.set(0,"01".getBytes());
        msan.set(1,"10".getBytes());

        int n=50;
        int k=10;
        int[] param=new int[]{n,k};
        int L=10;
        String[] U = new String[]{"1","2","3","4"};
        String[] R = new String[]{"1","2","3"};
        String[] S = new String[]{"1","2","3"};
        String T = "1 and 2";
        String P = "1 and 2 and 3";
        FSEdit fsEdit = new FSEdit();
        FSEditMasterPublicKey mpk= fsEdit.setup(pairing,U,param,L);
        FSEditPublicKey pk=mpk.getPk();
        FSEditMasterKey mk=mpk.getMk();
        Map<String, Long> detailTime =new HashMap<>();
        FSEditSignKey ekr=fsEdit.ekgen(pk,mk,R,detailTime);
        PESAttributeKey sks=fsEdit.skgen(pk,mk,S);
        try {
            FSEditCiphertext  ct=fsEdit.encrypt(pk,tao,m,T,P,K,ekr);
//            String retao12=fsEdit.dec(pk,ct,ekr.getAkr());
            String retao=fsEdit.dec(pk,ct,sks);
            FSEditCiphertext  ctChg=fsEdit.sanitize(pk,T,ct.getPi(),tao,msan,dm,sks);
            PESAttributeKey sks1=fsEdit.skpun(pk,"tao1",sks);
            String retao1=fsEdit.dec(pk,ctChg,sks1);
        }catch (Exception e){
            e.printStackTrace();
        }

    }
}
