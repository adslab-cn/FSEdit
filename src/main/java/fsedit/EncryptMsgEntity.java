package fsedit;

import fsedit.pes.PESSignature;
import basic.SerializeUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.io.IOException;
import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

@Setter
@Getter
@NoArgsConstructor
public class EncryptMsgEntity implements Serializable {
    List<byte[]> msgByte;
    String tao;
    transient ArrayList<Element> Xi;
    byte[][] byteXi;
    transient PESSignature sigma;

    public EncryptMsgEntity(List<byte[]> msgByte, String tao, ArrayList<Element> Xi, PESSignature sigma){
        this.msgByte = msgByte;
        this.tao=tao;
        this.Xi = Xi;
        this.byteXi = new byte[this.Xi.size()][];
        for(int i=0;i<this.Xi.size();i++){
            this.byteXi[i] = this.Xi.get(i).toBytes();
        }
        this.sigma=sigma;
    }

    public EncryptMsgEntity(String tao, ArrayList<Element> Xi){
        this.tao=tao;
        this.Xi = Xi;
        this.byteXi = new byte[this.Xi.size()][];
        for(int i=0;i<this.Xi.size();i++){
            this.byteXi[i] = this.Xi.get(i).toBytes();
        }
    }
    public void setXiFromByte(Pairing pairing){
        this.Xi = new ArrayList<>();
        for(int i=0;i<this.byteXi.length;i++){
            this.Xi.add(pairing.getG1().newElementFromBytes(this.byteXi[i]).getImmutable());
        }
    }

//    private void readObject(ObjectInputStream in)throws IOException, ClassNotFoundException{
//        this.msgByte=(List<byte[]>)in.readObject();
//        //readobject()返回的是object，要强制类型转换
//        this.tao=(String) in.readObject();
//        this.tao1=tao;
//        this.byteXi =(byte[][])in.readObject();
//
//}

    public static void main(String[] args) throws IOException, ClassNotFoundException {
        Pairing pairing = PairingFactory.getPairing("params/MNT224.properties");
        ArrayList<Element> Xi = new ArrayList<>();
        List<byte[]> X_iChgByte = new ArrayList<>();
        for(int i=0;i<5;i++){
            Xi.add(pairing.getG1().newRandomElement().getImmutable());
            X_iChgByte.add(Xi.get(i).toBytes());
        }
        PESSignature sigma =new PESSignature();
        sigma.setM("ssssss");
        EncryptMsgEntity s1=new EncryptMsgEntity(null,"tao",Xi,null);


        byte[] wr = SerializeUtils.serializeToByte(s1);
        EncryptMsgEntity tt = (EncryptMsgEntity)SerializeUtils.DeserializeByteToObject(s1.getClass(),wr);

       String r = "1111";
    }

}
