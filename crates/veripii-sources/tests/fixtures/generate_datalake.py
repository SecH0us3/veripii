# Small files from real writers (pyarrow, fastavro) for crates/veripii-sources/tests/datalake.rs.
# Usage: python -I generate_datalake.py <path to datalake.rs> <out dir>; PAN and EMAIL are read from the test's constants.
import sys,re,os,warnings; warnings.simplefilter('ignore')
import pyarrow as pa,pyarrow.ipc as ipc,pyarrow.orc as orc,pyarrow.feather as fe,fastavro
src=open(sys.argv[1]).read(); O=sys.argv[2]; os.makedirs(O,exist_ok=True)
C={k:''.join(re.findall(r'"([^"]*)"',re.search(r'const %s: &str = ([^;]+);'%k,src)[1])) for k in ('PAN','EMAIL')}
n=40; rows=[{'id':i,'card':C['PAN'],'mail':C['EMAIL'],'status':['new','active','closed'][i%3],'ok':i%2==0,'amt':i*1.5} for i in range(n)]
t=pa.Table.from_pylist(rows); d=t.set_column(3,'status',t['status'].dictionary_encode())
for c in ('zlib','snappy','zstd','lz4','uncompressed'): orc.write_table(t,f'{O}/pyarrow_{c}.orc',compression=c)
orc.write_table(t,f'{O}/pyarrow_dict.orc',dictionary_key_size_threshold=1.0,compression='zlib')
for c in (None,'lz4','zstd'):
    with ipc.new_file(f'{O}/pyarrow_{c or "plain"}.arrow',d.schema,options=ipc.IpcWriteOptions(compression=c)) as w: w.write_table(d)
with ipc.new_stream(f'{O}/pyarrow_stream.arrows',d.schema) as w: w.write_table(d)
fe.write_feather(d,f'{O}/pyarrow_v1.feather',version=1)
S={'type':'record','name':'r','fields':[{'name':k,'type':v} for k,v in (('id','int'),('card','string'),('mail','string'),('status','string'),('ok','boolean'),('amt','double'))]}
for c in ('null','deflate','bzip2','xz'):
    with open(f'{O}/fastavro_{c}.avro','wb') as f: fastavro.writer(f,S,rows,codec=c)
