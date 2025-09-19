package fceds.tabs.SubGD;

import it.unisa.dia.gas.jpbc.Element;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

@NoArgsConstructor
@Setter
@Getter
public class NIZK_Temp implements Serializable {
    transient Element[][] C;
    byte[][][] CByte;
    List<NIZK_Statement> statements_PPE = new ArrayList<>();
    List<NIZK_Proof> proofs_PPE = new ArrayList<>();
    List<Statement> statements_QE = new ArrayList<>();// statement for lamda
    List<SingleProof_subGD> proofs_QE = new ArrayList<>();
    List<Statement> statements_QE_1 = new ArrayList<>();// statement for lamda
    List<SingleProof_subGD> proofs_QE_1 = new ArrayList<>();

    public NIZK_Temp(Element[][] C, List<NIZK_Statement> statements_PPE,List<NIZK_Proof> proofs_PPE,List<Statement> statements_QE,
                      List<SingleProof_subGD> proofs_QE,List<Statement> statements_QE_1,List<SingleProof_subGD> proofs_QE_1){
        this.CByte = new byte[C.length][C[0].length][];
        for(int i =0;i<C.length;i++){
            for(int j=0;j<C[0].length;j++){
                this.CByte[i][j] = C[i][j].toBytes();
            }
        }
        this.statements_PPE = statements_PPE;
        this.proofs_PPE =proofs_PPE;
        this.statements_QE = statements_QE;
        this.proofs_QE = proofs_QE;
        this.statements_QE_1 =statements_QE_1;
        this.proofs_QE_1 =proofs_QE_1;
    }
}
