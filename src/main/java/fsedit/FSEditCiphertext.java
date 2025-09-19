package fsedit;

import fsedit.pes.PESCiphertext;
import lombok.Getter;
import lombok.Setter;

import java.io.Serializable;
import java.util.List;

@Getter
@Setter
public class FSEditCiphertext implements Serializable {
    PESCiphertext c;
    byte[] aesBufc;
    FSEditSignature pi;
    transient String tao;
    transient List<byte[]> msgByte;
    transient String encryptPolicy;
    public FSEditCiphertext(PESCiphertext c, byte[] aesBufc, FSEditSignature pi){
        this.c =c;
        this.aesBufc =aesBufc;
        this.pi = pi;
    }
}
